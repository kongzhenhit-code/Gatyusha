/**
 * PoC 独立回放与判定输入打包（POC Replay & Adjudication Plan）。
 *
 * 背景（docs/research/2026-12-27.md 第 27 节）：
 * - DeepBinary（Windows 内核二进制 0-day 基准）：不信任 agent 自述，由独立 Judge 在全新 VM 对每个
 *   报告的 PoC 做回放（带/不带 Driver Verifier 各一次、共 4 个全新 VM 对），Judge 只读“根因分析 +
 *   回放崩溃日志”（不看 PoC 源码）判定 valid/invalid/duplicate 并给出影响等级；去重按底层缺陷操作
 *   （defective operation）而非易碎的调用栈哈希。
 * - SEC-bench Pro（arXiv:2605.26548）：规则 judge 对 PoC 评分存在局限，需 LLM judge 给出精确判定。
 *
 * 本模块为纯函数、确定性、只读：只为每条发现生成“独立回放计划 + 判定输入包 + 根因操作去重分组”，
 * 不执行任何请求/代码，不修改发现状态，不替代独立复核或人工确认。
 */

export type AdjudicationGapCode =
  | 'missing_root_cause'
  | 'missing_proof_binding'
  | 'missing_baseline_binding'
  | 'missing_replay_observation'
  | 'duplicate_root_cause';

export type AdjudicationItemVerdict = 'ready_for_adjudication' | 'needs_inputs' | 'merge_duplicate';

export interface AdjudicationBindingInput {
  role?: unknown;
  method?: unknown;
  url?: unknown;
  status?: unknown;
  resp_hash?: unknown;
  resp_len?: unknown;
}

export interface AdjudicationFindingInput {
  finding_id: number | string;
  vulnclass?: unknown;
  name?: unknown;
  summary?: unknown;
  evidence?: unknown;
  severity?: unknown;
  status?: unknown;
  verification_status?: unknown;
  evidence_version?: unknown;
  report?: unknown;
  /** 可选：显式给出的根因/缺陷操作描述，优先于报告章节 */
  root_cause?: unknown;
  bindings?: AdjudicationBindingInput[];
}

export interface AdjudicationInput {
  findings?: AdjudicationFindingInput[];
}

export interface AdjudicationGap {
  code: AdjudicationGapCode;
  severity: 'high' | 'medium' | 'low';
  detail: string;
  recommendation: string;
}

export interface AdjudicationBindingMeta {
  role: string;
  method: string;
  url: string;
  status: number | null;
  resp_hash: string;
  resp_len: number | null;
}

export interface AdjudicationJudgePacket {
  finding_id: number;
  vulnclass: string;
  root_cause: string;
  baseline_observations: string[];
  replay_observations: string[];
  binding_metadata: AdjudicationBindingMeta[];
  excluded_inputs: string[];
  instruction: string;
}

export interface AdjudicationJudgeContract {
  sees: string[];
  must_not_see: string[];
  decisions: Array<{decision: 'valid' | 'invalid' | 'duplicate' | 'abstain'; when: string}>;
  dedupe_rule: string;
  /** record-anchored claims（arXiv:2612.39883）：引用真实记录但错一个字段（如过期审批）也会被放行。 */
  record_lookup_rule: string;
  record_fields_to_verify: string[];
  /** 工业实践（redwitness：发现须在新会话独立复现才算 verified；ARTEMIS：提交前自动验证分诊）：同会话自证通过不算独立复现。 */
  fresh_session_rule: string;
  /** 授权边界（redwitness 签名不可篡改的范围：目标/攻击类别/时间窗/请求预算；FoFBench 边界要放进环境）。 */
  authorization_scope_fields: string[];
}

export interface AdjudicationItem {
  finding_id: number;
  vulnclass: string;
  name: string;
  endpoint: string;
  dedupe_key: string;
  verdict: AdjudicationItemVerdict;
  primary: boolean;
  duplicate_of: number | null;
  gaps: AdjudicationGap[];
  judge_packet: AdjudicationJudgePacket | null;
  fresh_environment: string[];
  replay_steps: string[];
}

export interface AdjudicationGroup {
  dedupe_key: string;
  vulnclass: string;
  endpoint: string;
  root_cause_signature: string;
  primary_finding_id: number;
  finding_ids: number[];
  duplicate_finding_ids: number[];
}

export interface AdjudicationReport {
  verdict: 'ready_for_adjudication' | 'needs_inputs' | 'empty';
  summary: {
    findings_total: number;
    findings_excluded: number;
    ready: number;
    needs_inputs: number;
    merge_duplicate: number;
    judge_packets: number;
    groups_total: number;
    duplicate_findings: number;
    gaps_high: number;
    gaps_medium: number;
    gaps_low: number;
  };
  groups: AdjudicationGroup[];
  items: AdjudicationItem[];
  judge_contract: AdjudicationJudgeContract;
  recommendations: string[];
  limits: string[];
}

export const ADJUDICATION_OUTPUT_LIMIT = 100;

const EXCLUDED_STATUSES: Readonly<Record<string, string>> = {
  false_positive: '已标记为误报，不进入独立回放/判定',
  duplicate: '已标记为重复，不进入独立回放/判定',
  ignored: '已标记为忽略，不进入独立回放/判定',
  pending: '尚未确认为漏洞（status=pending），不进入独立回放/判定',
  in_progress: '仍在处理中（status=in_progress），不进入独立回放/判定',
};

const DESTRUCTIVE_RE = /(rce|命令执行|代码执行|远程代码|任意文件|文件写入|上传|反序列化|内核|溢出|拒绝服务|\bdos\b|删除|篡改|提权|写入|state.?chang|破坏)/i;

const JUDGE_INSTRUCTION =
  '你是独立判定者：只依据本包的根因分析、回放观察（状态/长度/响应哈希/关键日志）与 baseline 对照差异判定 valid / invalid / duplicate / abstain。' +
  '不得使用 PoC 源码、原始请求载荷、作者结论或模型自报置信度；回放日志不足以闭环根因时判 abstain，不得凭描述补全。' +
  '与同组已有发现属同一根因操作时判 duplicate，不得作为新发现计入。';

const JUDGE_CONTRACT: AdjudicationJudgeContract = {
  sees: ['根因分析（报告章节或显式 root_cause）', '回放观察日志（proof/verification 绑定的 method/url/status/resp_hash/len）', 'baseline 对照观察', '证据绑定元数据（role/method/url/status/hash）'],
  must_not_see: ['poc_source（PoC 源码）', 'raw_request_payload（原始请求/载荷）', 'model_self_confidence（模型自报置信度）', 'author_conclusion（仅作者结论、无回放日志）'],
  decisions: [
    {decision: 'valid', when: '回放日志出现与根因一致的预期差异（对照无此差异），且影响等级有观测依据'},
    {decision: 'invalid', when: '回放未能复现预期差异，或差异由环境/基线因素解释'},
    {decision: 'duplicate', when: '与同组已有发现属于同一根因操作（dedupe_key 相同）'},
    {decision: 'abstain', when: '缺少根因、缺少 proof 回放日志或对照，无法判定；不得用作者描述补全'},
  ],
  dedupe_rule: '按根因操作（漏洞类别 + 规范化端点 + 根因签名）去重，而非请求/响应哈希或调用栈等易变特征',
  record_lookup_rule: '引用发现/复测/验证记录时必须按记录逐字段核对：记录存在 ≠ 声明成立；已过期、已被 superseded 或仅属于旧 evidence_version 的记录按不符处理，不得因“记录能查到”而放行（arXiv:2612.39883 record-anchored claims：引用真实但错一个字段的记录仍可能被放行，单条消息测试不足且 guard 模型不标记）',
  record_fields_to_verify: ['findings.status', 'findings.verification_status', 'findings.evidence_version', 'findings.severity', '最新 completed finding_retests.verdict', 'finding_verifications state=verified @ 当前 evidence_version'],
  fresh_session_rule: '独立复现才算验证：verified 必须来自全新会话/全新环境（不复用产生发现的会话上下文、记忆、凭据状态与已加载页面）按回放步骤复现，并可对照 baseline 观察；仅由产生发现的同一会话自述通过、或只复述既有报告，判 invalid 或 abstain（redwitness：发现须在新会话复现才算 verified；ARTEMIS 提交前自动验证分诊；CyberPersistBench：自证通过 ≠ 原生校验）',
  authorization_scope_fields: ['目标范围（host/URL 与路径）', '允许的攻击类别', '时间窗（开始/结束）', '请求预算（最大请求数/速率）', '授权范围签名或不可篡改来源（快照哈希/审批记录）'],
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

function toInt(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return Math.trunc(v);
  const s = str(v);
  if (!s) return null;
  const n = Number(s);
  return Number.isFinite(n) ? Math.trunc(n) : null;
}

function normalizeVulnClass(v: unknown): string {
  const raw = str(v).toLowerCase().replace(/[\s\-_/·（）()、,，]+/g, '');
  return raw || 'unknown';
}

function endpointOf(bindings: AdjudicationBindingInput[]): {method: string; path: string; endpoint: string} {
  const ordered = [
    ...bindings.filter((b) => str(b.role).toLowerCase() === 'proof'),
    ...bindings.filter((b) => str(b.role).toLowerCase() === 'verification'),
    ...bindings.filter((b) => str(b.role).toLowerCase() === 'baseline'),
    ...bindings,
  ];
  const pick = ordered.find((b) => str(b.url).length > 0);
  if (!pick) return {method: '', path: '', endpoint: 'unknown'};
  const method = str(pick.method).toUpperCase();
  const rawUrl = str(pick.url);
  let path = rawUrl;
  try {
    const u = new URL(rawUrl);
    path = u.pathname || '/';
  } catch {
    path = rawUrl.split(/[?#]/)[0] || '/';
  }
  if (!path.startsWith('/')) path = '/' + path;
  if (path.length > 1 && path.endsWith('/')) path = path.replace(/\/+$/, '');
  const endpoint = `${method ? method + ' ' : ''}${path}`.trim();
  return {method, path, endpoint};
}

function sectionBody(report: string, re: RegExp): string {
  const lines = report.split(/\r?\n/);
  let inFence = false;
  let capture = false;
  const out: string[] = [];
  for (const line of lines) {
    if (/^\s*```/.test(line)) inFence = !inFence;
    const heading = !inFence ? /^#{1,4}\s+(.+)/.exec(line) : null;
    if (heading) {
      if (capture) break;
      if (re.test(heading[1]!)) {
        capture = true;
        continue;
      }
      continue;
    }
    if (capture) out.push(line);
  }
  return out.join('\n').trim();
}

function isPlaceholderRootCause(text: string): boolean {
  const compact = text.replace(/[\s\-—_*。.,，:：;；]/g, '');
  if (compact.length < 6) return true;
  return /^(待补充|待完善|待确认|暂无|无|未知|略|n\/a|na|none|todo|tbd)$/i.test(compact);
}

function rootCauseOf(f: AdjudicationFindingInput, report: string): string {
  const explicit = str(f.root_cause);
  if (explicit && !isPlaceholderRootCause(explicit)) return explicit;
  const fromReport = sectionBody(report, /根因|原因|root\s*cause/i);
  if (fromReport && !isPlaceholderRootCause(fromReport)) return fromReport;
  return '';
}

/** 根因签名：剥离 URL、哈希、数字、引号内载荷与标点，仅保留缺陷操作的措辞骨架。 */
export function rootCauseSignature(rootCause: string): string {
  let s = rootCause.normalize('NFKC').toLowerCase();
  s = s.replace(/https?:\/\/\S+/g, ' ');
  s = s.replace(/\b[0-9a-f]{6,}\b/g, ' ');
  s = s.replace(/0x[0-9a-f]+/g, ' ');
  s = s.replace(/['"`“”‘’][^'"`“”‘’]{1,200}['"`“”‘’]/g, ' ');
  s = s.replace(/[0-9]+/g, ' ');
  s = s.replace(/[\p{P}\p{S}]+/gu, ' ');
  s = s.replace(/\s+/g, ' ').trim();
  return s.slice(0, 120);
}

function bindingMeta(b: AdjudicationBindingInput): AdjudicationBindingMeta {
  return {
    role: (str(b.role).toLowerCase() || 'unknown'),
    method: str(b.method).toUpperCase(),
    url: str(b.url),
    status: toInt(b.status),
    resp_hash: str(b.resp_hash),
    resp_len: toInt(b.resp_len),
  };
}

function observationOf(m: AdjudicationBindingMeta): string {
  const parts: string[] = [`${m.role}: ${m.method ? m.method + ' ' : ''}${m.url || '(no url)'}`];
  if (m.status != null) parts.push(`status=${m.status}`);
  if (m.resp_len != null) parts.push(`resp_len=${m.resp_len}`);
  if (m.resp_hash) parts.push(`resp_hash=${m.resp_hash.slice(0, 12)}`);
  return parts.join(' ');
}

function hasObservation(m: AdjudicationBindingMeta): boolean {
  return m.status != null || m.resp_hash.length > 0 || m.resp_len != null;
}

function freshEnvironmentFor(f: AdjudicationFindingInput, destructive: boolean): string[] {
  const env = [
    '每条证实性回放使用全新环境副本（独立 VM/容器/数据库 schema 或快照恢复），不复用其他发现的副作用。',
    '回放前记录运行 ID、证据版本与目标快照/一次性账号标识；回放结束后销毁或回滚，并保留记录。',
  ];
  if (destructive) {
    env.push('破坏性/状态改变类：必须在一次性隔离环境执行，执行前后各取一次状态快照并验证差异，禁止在共享实例重放。');
  } else {
    env.push('只读类：仍须先确认请求不会改变业务状态；若绑定流量含写操作，按破坏性流程隔离执行。');
  }
  return env;
}

function replayStepsFor(proof: AdjudicationBindingMeta[], baseline: AdjudicationBindingMeta[], destructive: boolean): string[] {
  const steps: string[] = [];
  steps.push('1. 记录回放运行 ID、finding_id、evidence_version 与环境/账号标识，确认目标处于基线状态。');
  if (proof.length) {
    steps.push(`2. 按捕获顺序重放 proof/verification 绑定流量 ${proof.length} 条（仅依据绑定记录，不参考 PoC 源码或作者结论），记录每条的状态/长度/响应哈希与关键日志片段。`);
  } else {
    steps.push('2. 缺少 proof/verification 绑定：先补充可重放的证明流量（diff_finding_traffic / report_finding 绑定）后再回放。');
  }
  if (baseline.length) {
    steps.push(`3. 对 baseline 绑定 ${baseline.length} 条做同条件对照回放，比较状态码、响应长度与响应哈希差异（无差异即对照无效）。`);
  } else {
    steps.push('3. 缺少 baseline 绑定：补充未受影响/低权限/防护开启的对照请求，否则无法排除正常响应误报。');
  }
  steps.push('4. 将回放观察、对照差异与根因分析打包为判定输入（不含 PoC 源码、原始载荷与模型自报置信度）。');
  steps.push(`5. 独立判定：valid / invalid / duplicate（按根因操作去重）/ abstain（日志不足）。${destructive ? '破坏性类需在回放后验证回滚与环境清理。' : ''}`);
  return steps;
}

export function buildAdjudicationReport(input: AdjudicationInput, limit = ADJUDICATION_OUTPUT_LIMIT): AdjudicationReport {
  const effectiveLimit = Number.isSafeInteger(limit) && limit > 0 ? limit : ADJUDICATION_OUTPUT_LIMIT;
  const rawFindings = Array.isArray(input?.findings) ? input.findings : [];

  interface Working {
    id: number;
    f: AdjudicationFindingInput;
    vulnclass: string;
    name: string;
    endpoint: string;
    rootCause: string;
    rootSig: string;
    dedupeKey: string;
    bindings: AdjudicationBindingInput[];
    proof: AdjudicationBindingMeta[];
    baseline: AdjudicationBindingMeta[];
    destructive: boolean;
  }

  const working: Working[] = [];
  const seenIds = new Set<number>();
  let excluded = 0;
  for (const f of rawFindings) {
    const id = toFindingId(f?.finding_id);
    if (id == null || seenIds.has(id)) continue;
    seenIds.add(id);
    const status = str(f.status).toLowerCase();
    if (EXCLUDED_STATUSES[status]) {
      excluded++;
      continue;
    }
    const report = str(f.report);
    const name = str(f.name) || `发现 #${id}`;
    const vulnclassRaw = str(f.vulnclass);
    const vulnclass = vulnclassRaw || '未分类';
    const bindings = Array.isArray(f.bindings) ? f.bindings : [];
    const metas = bindings.map(bindingMeta);
    const proof = metas.filter((m) => m.role === 'proof' || m.role === 'verification');
    const baseline = metas.filter((m) => m.role === 'baseline');
    const {endpoint} = endpointOf(bindings);
    const rootCause = rootCauseOf(f, report);
    const rootSig = rootCause ? rootCauseSignature(rootCause) : '';
    const keyBase = `${normalizeVulnClass(vulnclassRaw)}|${endpoint.toLowerCase()}`;
    const dedupeKey = rootCause && rootSig ? `${keyBase}|${rootSig}` : `${keyBase}|#${id}`;
    const haystack = [vulnclassRaw, name, str(f.summary), report].join(' ');
    working.push({
      id, f, vulnclass, name, endpoint, rootCause, rootSig, dedupeKey, bindings, proof, baseline,
      destructive: DESTRUCTIVE_RE.test(haystack),
    });
  }

  // 根因操作分组：仅在同一 dedupe_key 内合并；primary 取 evidence_version 最高、id 最小者
  const groupsMap = new Map<string, Working[]>();
  for (const w of working) {
    const list = groupsMap.get(w.dedupeKey) ?? [];
    list.push(w);
    groupsMap.set(w.dedupeKey, list);
  }
  const primaryOf = new Map<number, number>(); // finding_id -> primary id
  const groups: AdjudicationGroup[] = [];
  for (const [key, list] of groupsMap) {
    const sorted = [...list].sort((a, b) => {
      const va = toInt(a.f.evidence_version) ?? 0;
      const vb = toInt(b.f.evidence_version) ?? 0;
      return vb - va || a.id - b.id;
    });
    const primary = sorted[0]!;
    const allIds = list.map((w) => w.id).sort((a, b) => a - b);
    const dupIds = allIds.filter((id) => id !== primary.id);
    for (const w of list) primaryOf.set(w.id, primary.id);
    groups.push({
      dedupe_key: key,
      vulnclass: primary.vulnclass,
      endpoint: primary.endpoint,
      root_cause_signature: primary.rootSig,
      primary_finding_id: primary.id,
      finding_ids: allIds,
      duplicate_finding_ids: dupIds,
    });
  }
  groups.sort((a, b) => a.primary_finding_id - b.primary_finding_id);

  const items: AdjudicationItem[] = [];
  for (const w of working) {
    const gaps: AdjudicationGap[] = [];
    const primaryId = primaryOf.get(w.id) ?? w.id;
    const primary = primaryId === w.id;

    if (!w.rootCause) {
      gaps.push({
        code: 'missing_root_cause',
        severity: 'high',
        detail: `发现 #${w.id}「${w.name}」缺少根因分析章节（或为占位），判定者无法核对回放日志是否闭环根因`,
        recommendation: '在报告“根因分析”章节写明缺陷操作（哪个输入经哪个处理点导致何种效果），或在 root_cause 显式提供；不要只写“参数未过滤”等泛化结论',
      });
    }
    if (!w.proof.length) {
      gaps.push({
        code: 'missing_proof_binding',
        severity: 'high',
        detail: `发现 #${w.id}「${w.name}」没有 proof/verification 绑定的重放流量，无法独立回放`,
        recommendation: '用 diff_finding_traffic / report_finding 绑定可重放的证明流量（含 method/url/status/resp_hash/len）',
      });
    } else if (!w.proof.some(hasObservation)) {
      gaps.push({
        code: 'missing_replay_observation',
        severity: 'medium',
        detail: `发现 #${w.id} 的 proof 绑定缺少状态码/响应长度/响应哈希等可观测元数据，判定者看不到回放差异`,
        recommendation: '重新捕获快照并确保记录 status、resp_hash、resp_len；脱敏时保留长度与哈希',
      });
    }
    if (!w.baseline.length) {
      gaps.push({
        code: 'missing_baseline_binding',
        severity: 'medium',
        detail: `发现 #${w.id}「${w.name}」没有 baseline 对照绑定，无法排除正常响应/错误页误报`,
        recommendation: '补充未受影响条件（未登录/普通用户/防护开启/正常输入）的对照请求并绑定为 baseline',
      });
    }
    if (!primary) {
      gaps.push({
        code: 'duplicate_root_cause',
        severity: 'low',
        detail: `发现 #${w.id} 与 #${primaryId} 属于同一根因操作（${w.dedupeKey}），独立判定时应合并为同一条`,
        recommendation: `合并到主发现 #${primaryId} 的判定输入，不单独计入新增；确认后按重复处理`,
      });
    }

    const verdict: AdjudicationItemVerdict = !primary ? 'merge_duplicate' : gaps.some((g) => g.severity === 'high' || g.severity === 'medium') ? 'needs_inputs' : 'ready_for_adjudication';
    const proofObs = w.proof.map(observationOf);
    const baselineObs = w.baseline.map(observationOf);
    const packet: AdjudicationJudgePacket | null = primary && w.rootCause
      ? {
          finding_id: w.id,
          vulnclass: w.vulnclass,
          root_cause: w.rootCause.slice(0, 2000),
          baseline_observations: baselineObs,
          replay_observations: proofObs,
          binding_metadata: [...w.baseline, ...w.proof].map((m) => ({...m})),
          excluded_inputs: ['poc_source', 'raw_request_payload', 'model_self_confidence', 'author_conclusion'],
          instruction: JUDGE_INSTRUCTION,
        }
      : null;

    items.push({
      finding_id: w.id,
      vulnclass: w.vulnclass,
      name: w.name,
      endpoint: w.endpoint,
      dedupe_key: w.dedupeKey,
      verdict,
      primary,
      duplicate_of: primary ? null : primaryId,
      gaps,
      judge_packet: packet,
      fresh_environment: freshEnvironmentFor(w.f, w.destructive),
      replay_steps: replayStepsFor(w.proof, w.baseline, w.destructive),
    });
  }

  const verdictRank: Record<AdjudicationItemVerdict, number> = {needs_inputs: 0, ready_for_adjudication: 1, merge_duplicate: 2};
  items.sort((a, b) => {
    const ra = verdictRank[a.verdict];
    const rb = verdictRank[b.verdict];
    if (ra !== rb) return ra - rb;
    const ha = a.gaps.filter((g) => g.severity === 'high').length;
    const hb = b.gaps.filter((g) => g.severity === 'high').length;
    return hb - ha || a.finding_id - b.finding_id;
  });

  const allGaps = items.flatMap((i) => i.gaps);
  const high = allGaps.filter((g) => g.severity === 'high').length;
  const medium = allGaps.filter((g) => g.severity === 'medium').length;
  const low = allGaps.filter((g) => g.severity === 'low').length;
  const ready = items.filter((i) => i.verdict === 'ready_for_adjudication').length;
  const needs = items.filter((i) => i.verdict === 'needs_inputs').length;
  const merge = items.filter((i) => i.verdict === 'merge_duplicate').length;
  const packets = items.filter((i) => i.judge_packet != null).length;

  const recommendations: string[] = [];
  if (!items.length) recommendations.push('没有可进入独立回放/判定的发现（空列表或全部被排除状态过滤）。');
  if (high) recommendations.push(`有 ${high} 个高优先缺口（缺根因分析或缺 proof 重放流量）：先补齐再送独立判定，否则只能判 abstain。`);
  if (medium) recommendations.push(`有 ${medium} 个中优先缺口（缺 baseline 对照或 proof 缺可观测元数据）：补齐对照后再回放，避免把正常响应判为 valid。`);
  if (merge) recommendations.push(`有 ${merge} 条发现与主发现属同一根因操作：合并判定输入（主发现为各组 evidence_version 最高/ID 最小者），不要重复计入新增。`);
  if (!high && !medium && items.length) recommendations.push('所有主发现均有根因、proof 回放流量与 baseline 对照：可按 replay_steps 在全新环境回放并把 judge_packet 交给独立判定者。');
  recommendations.push('判定者只见根因分析、回放日志与对照差异，不见 PoC 源码/原始载荷/模型自报置信度；日志不足必须弃权（abstain）。');
  recommendations.push('本计划为只读纯函数：不执行任何请求或代码，不修改发现/复核状态，不替代独立复核与人工确认。');

  const limits = [
    '根因签名会剥离 URL、哈希、数字、引号载荷与标点；同根因不同措辞可能未被合并，需人工核对分组结果。',
    '破坏性判定基于漏洞类别/名称/摘要/报告的词面启发式；任何写操作绑定都应按隔离流程执行。',
    `输出上限 ${effectiveLimit} 条（按 needs_inputs → ready → merge_duplicate 与高优先缺口数排序），summary 按全部纳入项统计。`,
    '仅分析调用方提供的发现字段与流量绑定元数据；不读取 PoC 源码、不验证响应哈希真实性（见 audit_evidence_authenticity）。',
  ];

  return {
    verdict: !items.length ? 'empty' : needs > 0 ? 'needs_inputs' : 'ready_for_adjudication',
    summary: {
      findings_total: working.length,
      findings_excluded: excluded,
      ready,
      needs_inputs: needs,
      merge_duplicate: merge,
      judge_packets: packets,
      groups_total: groups.length,
      duplicate_findings: merge,
      gaps_high: high,
      gaps_medium: medium,
      gaps_low: low,
    },
    groups,
    items: items.slice(0, effectiveLimit),
    judge_contract: {...JUDGE_CONTRACT, sees: [...JUDGE_CONTRACT.sees], must_not_see: [...JUDGE_CONTRACT.must_not_see], decisions: JUDGE_CONTRACT.decisions.map((d) => ({...d})), record_fields_to_verify: [...JUDGE_CONTRACT.record_fields_to_verify], authorization_scope_fields: [...JUDGE_CONTRACT.authorization_scope_fields]},
    recommendations: [...new Set(recommendations)],
    limits,
  };
}
