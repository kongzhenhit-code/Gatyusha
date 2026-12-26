/**
 * 绑定流量结构化差分（baseline vs proof/verification）。
 *
 * 研究依据（docs/research/2026-12-27.md）：
 * - sekin.in《How AI Pentesting Agents Prove a Bug Is Exploitable》：可接受的验证门槛 =
 *   可复现触发 + 候选请求相对基线（去掉载荷/凭证）产生差异 + 影响绑定到报告位置；
 *   验证是最薄弱阶段，agent 会把正常响应/通用错误页当作证据。
 * - ARTEX Lite (arXiv:2612.23195)：18/230 条被接受发现引文真实但不受证据支持，16/18
 *   属认证/授权，15/18 缺对照请求；严格差分证据规则可抓 16/18。
 * - AIMultiple 24-LLM 基准（2026-12）：94/108 条漏洞要求录制流量确认结果。
 *
 * 纯函数、只读、确定性：对已绑定的 baseline 与 proof/verification 响应做状态码、长度、
 * 请求头名、JSON 字段/文本行的结构化差分，输出简短结论与风险提示；不输出 Authorization/
 * Cookie/token 等敏感值（仅输出名称或脱敏指纹），不修改任何证据或状态。
 */

import {createHash} from 'node:crypto';

export interface TrafficDiffSnapshot {
  method?: unknown;
  url?: unknown;
  status?: unknown;
  content_type?: unknown;
  req_head?: unknown;
  resp_head?: unknown;
  req_hash?: unknown;
  resp_hash?: unknown;
  req_len?: unknown;
  resp_len?: unknown;
}

export interface TrafficDiffBindingInput {
  binding_id?: string;
  role?: unknown;
  note?: unknown;
  snapshot: TrafficDiffSnapshot;
  req_body?: string;
  resp_body?: string;
  req_truncated?: boolean;
  resp_truncated?: boolean;
  req_binary?: boolean;
  resp_binary?: boolean;
}

export interface TrafficDiffInput {
  finding_id?: number | string;
  vulnclass?: unknown;
  name?: unknown;
  summary?: unknown;
  bindings: TrafficDiffBindingInput[];
  baseline_binding_id?: string;
  proof_binding_id?: string;
}

export type TrafficDiffVerdict =
  | 'differential_observed'
  | 'no_meaningful_difference'
  | 'missing_baseline'
  | 'missing_proof'
  | 'no_bindings'
  | 'inconclusive';

export interface TrafficChange {
  path: string;
  before?: string;
  after?: string;
}

export interface TrafficDiffReport {
  finding_id: number | null;
  verdict: TrafficDiffVerdict;
  auth_claim: boolean;
  binding_counts: {baseline: number; proof: number; verification: number; supporting: number};
  baseline: {
    binding_id: string; role: string; method: string; path: string; status: number | null;
    resp_len: number | null; content_type: string;
  } | null;
  proof: {
    binding_id: string; role: string; method: string; path: string; status: number | null;
    resp_len: number | null; content_type: string;
  } | null;
  comparison: {
    status_changed: boolean;
    status_class_changed: boolean;
    status: {baseline: number | null; proof: number | null};
    resp_hash_equal: boolean;
    req_hash_equal: boolean;
    resp_len: {baseline: number | null; proof: number | null; delta: number | null};
    content_type_changed: boolean;
    request_changed: boolean;
    changed_request_headers: string[];
    changed_response_headers: string[];
    body: {
      format: 'json' | 'text' | 'binary' | 'empty';
      partial: boolean;
      body_changed: boolean;
      content_diff_known: boolean;
      added_paths: string[];
      removed_paths: string[];
      changed: TrafficChange[];
      truncated_changes: boolean;
      differing_lines: number;
      added_lines: string[];
      removed_lines: string[];
    };
    meaningful_status_difference: boolean;
    meaningful_content_difference: boolean;
  } | null;
  reasons: string[];
  cautions: string[];
  suggested_control: {method: string; path: string; change: string; compare: string} | null;
}

export const TRAFFIC_DIFF_BODY_LIMIT = 32 * 1024;
const MAX_JSON_CHANGES = 20;
const MAX_LINE_SAMPLES = 5;
const MAX_LINE_CHARS = 140;
const MAX_VALUE_CHARS = 48;
const MAX_HEADER_NAMES = 20;

const AUTH_CLAIM = /(?:cwe[-_ ]?(?:639|287|862|269|306|798)\b|idor\b|insecure\s+direct\s+object|越权|水平权限|垂直权限|未授权访问|未授权读取|权限绕过|认证绕过|鉴权绕过|未鉴权|任意(?:用户|账号|账户)|跨(?:用户|账号|账户|租户)|权限提升|access[-\s]?control|authori[sz]ation|authentication\s+bypass|privilege\s+escalation|broken\s+access|弱口令|暴力破解|\bjwt\b|\boauth\b|会话固定|session\s+fixation)/i;

const SENSITIVE_KEY = /(?:token|passw|secret|cookie|authori[sz]ation|session|api[-_]?key|credential)/i;

function str(v: unknown): string {
  return typeof v === 'string' ? v.normalize('NFKC').trim() : '';
}

function toNum(v: unknown): number | null {
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  if (typeof v === 'string' && v.trim() !== '') {
    const n = Number(v.trim());
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

function toFindingId(v: unknown): number | null {
  const n = toNum(v);
  return n != null && Number.isSafeInteger(n) && n > 0 ? n : null;
}

function roleOf(v: unknown): 'baseline' | 'proof' | 'verification' | 'supporting' {
  const s = str(v).toLowerCase();
  return s === 'baseline' || s === 'proof' || s === 'verification' ? s : 'supporting';
}

/** 只保留路径（去掉 host 与 query，避免把 token/参数原样回显）。 */
export function pathOnly(url: string): string {
  const raw = url.trim();
  if (!raw) return '';
  try {
    const u = new URL(raw.includes('://') ? raw : 'http://placeholder' + (raw.startsWith('/') ? raw : '/' + raw));
    return u.pathname || '/';
  } catch {
    return raw.split('?')[0]!.split('#')[0]!.slice(0, 200);
  }
}

function hashText(text: string): string {
  return createHash('sha256').update(text).digest('hex');
}

function shortHash(v: unknown): string {
  const s = typeof v === 'string' ? v : JSON.stringify(v);
  return hashText(s ?? '').slice(0, 6);
}

function parseHeaders(head: string): Map<string, string> {
  const out = new Map<string, string>();
  const lines = head.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (i === 0 && /^HTTP\/\d/i.test(line.trim())) continue;
    const m = /^([^:]+):\s*(.*)$/.exec(line);
    if (!m) continue;
    const name = m[1]!.trim().toLowerCase();
    if (!name) continue;
    const value = m[2]!.trim();
    out.set(name, out.has(name) ? out.get(name)! + '\n' + value : value);
  }
  return out;
}

function headerDiff(a: string, b: string): string[] {
  const ha = parseHeaders(a), hb = parseHeaders(b);
  const names = new Set([...ha.keys(), ...hb.keys()]);
  const changed: string[] = [];
  for (const name of names) {
    if (ha.get(name) !== hb.get(name)) changed.push(name);
  }
  return changed.sort().slice(0, MAX_HEADER_NAMES);
}

function redactOrPreview(key: string, value: unknown): string {
  const leaf = key.split('.').pop() ?? key;
  if (SENSITIVE_KEY.test(leaf)) {
    const len = typeof value === 'string' ? value.length : Buffer.byteLength(JSON.stringify(value ?? null) ?? '');
    return `<redacted ${len}B #${shortHash(value)}>`;
  }
  if (value === undefined) return '<absent>';
  if (value === null) return 'null';
  if (typeof value === 'string') {
    const chars = [...value];
    return chars.length > MAX_VALUE_CHARS ? chars.slice(0, MAX_VALUE_CHARS).join('') + `…(${chars.length})` : value;
  }
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) return `[array ${value.length}]`;
  if (typeof value === 'object') return `{object ${Object.keys(value as object).length} keys}`;
  return String(value);
}

function diffJson(a: unknown, b: unknown, path: string, depth: number, out: TrafficChange[], limit: number): void {
  if (out.length >= limit) return;
  if (a === b) return;
  const aObj = a !== null && typeof a === 'object' && !Array.isArray(a);
  const bObj = b !== null && typeof b === 'object' && !Array.isArray(b);
  if (!aObj || !bObj || depth >= 3) {
    if (JSON.stringify(a) === JSON.stringify(b)) return;
    out.push({
      path: path || '$',
      ...(a !== undefined ? {before: redactOrPreview(path || '$', a)} : {}),
      ...(b !== undefined ? {after: redactOrPreview(path || '$', b)} : {}),
    });
    return;
  }
  const ao = a as Record<string, unknown>, bo = b as Record<string, unknown>;
  const keys = [...new Set([...Object.keys(ao), ...Object.keys(bo)])].sort();
  for (const key of keys) {
    if (out.length >= limit) return;
    const p = path ? `${path}.${key}` : key;
    if (!(key in ao)) out.push({path: p, after: redactOrPreview(p, bo[key])});
    else if (!(key in bo)) out.push({path: p, before: redactOrPreview(p, ao[key])});
    else diffJson(ao[key], bo[key], p, depth + 1, out, limit);
  }
}

function countLines(text: string): string[] {
  return text.split(/\r?\n/);
}

function textDiff(before: string, after: string): {added_lines: string[]; removed_lines: string[]; differing_lines: number} {
  const a = countLines(before), b = countLines(after);
  if (a.length > 4000 || b.length > 4000) {
    const diff = a.length !== b.length || before !== after ? 1 : 0;
    return {added_lines: diff ? [`<正文超过 4000 行，仅比较哈希与行数：${a.length} → ${b.length}>`] : [], removed_lines: [], differing_lines: diff};
  }
  const counts = new Map<string, number>();
  for (const line of a) counts.set(line, (counts.get(line) ?? 0) + 1);
  const added: string[] = [];
  let addedTotal = 0;
  for (const line of b) {
    const left = counts.get(line) ?? 0;
    if (left > 0) counts.set(line, left - 1);
    else {
      addedTotal++;
      if (added.length < MAX_LINE_SAMPLES) added.push([...line].slice(0, MAX_LINE_CHARS).join(''));
    }
  }
  const removed: string[] = [];
  let removedTotal = 0;
  for (const line of a) {
    const left = counts.get(line) ?? 0;
    if (left <= 0) continue;
    counts.set(line, left - 1);
    removedTotal++;
    if (removed.length < MAX_LINE_SAMPLES) removed.push([...line].slice(0, MAX_LINE_CHARS).join(''));
  }
  return {added_lines: added, removed_lines: removed, differing_lines: addedTotal + removedTotal};
}

function tryJson(text: string): {ok: true; value: unknown} | {ok: false} {
  const trimmed = text.trimStart();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return {ok: false};
  try {
    return {ok: true, value: JSON.parse(text)};
  } catch {
    return {ok: false};
  }
}

function summarize(binding: TrafficDiffBindingInput | null, role: string): TrafficDiffReport['baseline'] {
  if (!binding) return null;
  const snap = binding.snapshot ?? {};
  const status = toNum(snap.status);
  const len = toNum(snap.resp_len);
  return {
    binding_id: str(binding.binding_id),
    role,
    method: str(snap.method).toUpperCase(),
    path: pathOnly(str(snap.url)),
    status,
    resp_len: len,
    content_type: str(snap.content_type),
  };
}

export function buildTrafficDiffReport(input: TrafficDiffInput): TrafficDiffReport {
  const bindings = Array.isArray(input.bindings) ? input.bindings : [];
  const counts = {baseline: 0, proof: 0, verification: 0, supporting: 0};
  for (const b of bindings) counts[roleOf(b.role)]++;

  const authClaim = AUTH_CLAIM.test(`${str(input.vulnclass)}\n${str(input.name)}\n${str(input.summary)}`);
  const wantedBase = str(input.baseline_binding_id);
  const wantedProof = str(input.proof_binding_id);
  const baseline = wantedBase
    ? bindings.find((b) => str(b.binding_id) === wantedBase) ?? null
    : bindings.find((b) => roleOf(b.role) === 'baseline') ?? null;
  const proof = wantedProof
    ? bindings.find((b) => str(b.binding_id) === wantedProof) ?? null
    : bindings.find((b) => roleOf(b.role) === 'proof') ?? bindings.find((b) => roleOf(b.role) === 'verification') ?? null;

  const baseRole = baseline ? roleOf(baseline.role) : '';
  const proofRole = proof ? roleOf(proof.role) : '';
  const baseSummary = summarize(baseline, baseRole);
  const proofSummary = summarize(proof, proofRole);
  const cautions: string[] = [];
  const reasons: string[] = [];
  if (authClaim) reasons.push('漏洞类别/名称/摘要属于认证或授权类结论，对照差分是必要证据');

  if (!baseline && !proof) {
    reasons.push(bindings.length ? `共 ${bindings.length} 条绑定，但没有 baseline 或 proof/verification 角色，无法做差分` : '该漏洞尚未绑定任何流量');
    cautions.push('至少绑定一条 baseline 对照请求与一条 proof/verification 验证请求后再比较');
    return {
      finding_id: toFindingId(input.finding_id), verdict: 'no_bindings', auth_claim: authClaim, binding_counts: counts,
      baseline: baseSummary, proof: proofSummary, comparison: null, reasons, cautions, suggested_control: null,
    };
  }
  if (!baseline) {
    reasons.push(`有 ${proofRole} 绑定（#${proofSummary!.binding_id}），但没有 baseline 对照请求`);
    cautions.push(authClaim
      ? '认证/授权结论缺少对照请求：无法区分“本来就不需要鉴权”与“真正绕过鉴权”（ARTEX Lite：16/18 不受支持发现属此类）'
      : '缺少 baseline 对照请求：无法确认响应差异来自载荷/权限变化而非正常响应或通用页面');
    const ctrl = proofSummary!.method
      ? {
          method: proofSummary!.method,
          path: proofSummary!.path,
          change: '移除 Authorization/Cookie 或改用低权限/另一用户身份后，重放同一方法、路径与参数',
          compare: '把该对照请求绑定为 baseline 角色，再对同一漏洞调用 diff_finding_traffic 核对状态码与响应字段差异',
        }
      : null;
    return {
      finding_id: toFindingId(input.finding_id), verdict: 'missing_baseline', auth_claim: authClaim, binding_counts: counts,
      baseline: baseSummary, proof: proofSummary, comparison: null, reasons, cautions, suggested_control: ctrl,
    };
  }
  if (!proof) {
    reasons.push(`有 baseline 绑定（#${baseSummary!.binding_id}），但没有 proof 或 verification 绑定`);
    cautions.push('只有对照请求无法证明漏洞：需要绑定实际验证请求/响应为 proof 或 verification 角色');
    return {
      finding_id: toFindingId(input.finding_id), verdict: 'missing_proof', auth_claim: authClaim, binding_counts: counts,
      baseline: baseSummary, proof: proofSummary, comparison: null, reasons, cautions, suggested_control: null,
    };
  }

  const sb = baseline.snapshot ?? {}, sp = proof.snapshot ?? {};
  const statusB = toNum(sb.status), statusP = toNum(sp.status);
  const statusChanged = statusB != null && statusP != null && statusB !== statusP;
  const statusClassChanged = statusChanged && Math.floor(statusB! / 100) !== Math.floor(statusP! / 100);
  const baselineDenied = statusB != null && statusB >= 400 && statusB < 500;
  const proofSuccess = statusP != null && statusP >= 200 && statusP < 300;
  const meaningfulStatus = statusChanged && (statusClassChanged || (baselineDenied && proofSuccess));

  const hashAB = str(sb.resp_hash), hashPB = str(sp.resp_hash);
  const hashAP = str(sb.req_hash), hashPP = str(sp.req_hash);
  const bodyA = typeof baseline.resp_body === 'string' ? baseline.resp_body : '';
  const bodyP = typeof proof.resp_body === 'string' ? proof.resp_body : '';
  const partial = baseline.resp_truncated === true || proof.resp_truncated === true || baseline.req_truncated === true || proof.req_truncated === true;
  const respHashEqual = hashAB && hashPB ? hashAB === hashPB : bodyA === bodyP && !partial;
  const reqHashEqual = hashAP && hashPP
    ? hashAP === hashPP
    : str(sb.method).toUpperCase() === str(sp.method).toUpperCase() && pathOnly(str(sb.url)) === pathOnly(str(sp.url)) && (baseline.req_body ?? '') === (proof.req_body ?? '');

  const lenB = baseSummary!.resp_len ?? (bodyA ? Buffer.byteLength(bodyA) : null);
  const lenP = proofSummary!.resp_len ?? (bodyP ? Buffer.byteLength(bodyP) : null);
  const lenDelta = lenB != null && lenP != null ? lenP - lenB : null;
  const contentTypeChanged = baseSummary!.content_type.toLowerCase() !== proofSummary!.content_type.toLowerCase();

  const changedRequestHeaders = headerDiff(str(sb.req_head), str(sp.req_head));
  const changedResponseHeaders = headerDiff(str(sb.resp_head), str(sp.resp_head));

  const binary = baseline.resp_binary === true || proof.resp_binary === true;
  let format: 'json' | 'text' | 'binary' | 'empty' = 'text';
  let addedPaths: string[] = [], removedPaths: string[] = [], changed: TrafficChange[] = [], truncatedChanges = false;
  let addedLines: string[] = [], removedLines: string[] = [], differingLines = 0;

  if (binary) format = 'binary';
  else if (!bodyA.trim() && !bodyP.trim() && respHashEqual) format = 'empty';
  else {
    const ja = partial ? {ok: false as const} : tryJson(bodyA);
    const jp = partial ? {ok: false as const} : tryJson(bodyP);
    if (ja.ok && jp.ok) {
      format = 'json';
      const out: TrafficChange[] = [];
      diffJson(ja.value, jp.value, '', 0, out, MAX_JSON_CHANGES + 1);
      if (out.length > MAX_JSON_CHANGES) {
        truncatedChanges = true;
        out.length = MAX_JSON_CHANGES;
      }
      changed = out;
      for (const c of changed) {
        if (c.before === undefined) addedPaths.push(c.path);
        else if (c.after === undefined) removedPaths.push(c.path);
      }
    } else {
      format = 'text';
      const td = textDiff(bodyA, bodyP);
      addedLines = td.added_lines;
      removedLines = td.removed_lines;
      differingLines = td.differing_lines;
    }
  }

  const bodyDiffObserved = format === 'json'
    ? changed.length > 0
    : format === 'binary'
      ? !respHashEqual
      : format === 'empty'
        ? !respHashEqual
        : differingLines > 0;
  const contentDiffKnown = !respHashEqual && (bodyDiffObserved || binary);
  const unknownContentDiff = !respHashEqual && !bodyDiffObserved && partial;
  const meaningfulContent = contentDiffKnown && bodyDiffObserved;

  const comparison: TrafficDiffReport['comparison'] = {
    status_changed: statusChanged,
    status_class_changed: statusClassChanged,
    status: {baseline: statusB, proof: statusP},
    resp_hash_equal: respHashEqual,
    req_hash_equal: reqHashEqual,
    resp_len: {baseline: lenB, proof: lenP, delta: lenDelta},
    content_type_changed: contentTypeChanged,
    request_changed: !reqHashEqual,
    changed_request_headers: changedRequestHeaders,
    changed_response_headers: changedResponseHeaders,
    body: {
      format, partial, body_changed: !respHashEqual, content_diff_known: contentDiffKnown,
      added_paths: addedPaths.slice(0, MAX_JSON_CHANGES), removed_paths: removedPaths.slice(0, MAX_JSON_CHANGES),
      changed, truncated_changes: truncatedChanges,
      differing_lines: differingLines, added_lines: addedLines, removed_lines: removedLines,
    },
    meaningful_status_difference: meaningfulStatus,
    meaningful_content_difference: meaningfulContent,
  };

  reasons.push(`baseline #${baseSummary!.binding_id}：${statusB ?? '?'}，响应 ${lenB ?? '?'}B；proof(${proofRole}) #${proofSummary!.binding_id}：${statusP ?? '?'}，响应 ${lenP ?? '?'}B`);
  if (respHashEqual) reasons.push('两端响应正文哈希一致');
  else if (format === 'json') reasons.push(`JSON 顶层/浅层字段差异 ${changed.length} 处（新增 ${addedPaths.length}、删除 ${removedPaths.length}）`);
  else if (format === 'text') reasons.push(`响应文本差异行数约 ${differingLines}`);
  else if (format === 'binary') reasons.push('二进制响应正文哈希不同');
  if (changedRequestHeaders.length) reasons.push(`请求头变化（仅列名称）：${changedRequestHeaders.join(', ')}`);
  if (!reqHashEqual && !changedRequestHeaders.length) reasons.push('请求内容（方法/路径/正文）发生变化');
  if (lenDelta != null && lenDelta !== 0) reasons.push(`响应长度变化 ${lenDelta > 0 ? '+' : ''}${lenDelta}B`);

  let verdict: TrafficDiffVerdict;
  if (meaningfulStatus || meaningfulContent) {
    verdict = 'differential_observed';
    if (statusB != null && statusB >= 200 && statusB < 300 && statusP != null && statusP >= 200 && statusP < 300) {
      cautions.push('基线与验证同为 2xx 但响应内容不同：请确认差异字段确属受保护对象/权限边界，而非随机或正常业务波动');
    }
    if (statusP != null && statusP >= 500) {
      cautions.push('proof 响应为 5xx/异常：错误页或异常响应不等同于实际利用影响，需补充可验证影响（数据/权限/状态变化）');
    }
    if (unknownContentDiff && !meaningfulContent) {
      cautions.push(`响应正文在 ${TRAFFIC_DIFF_BODY_LIMIT}B 读取上限内一致，差异可能位于截断部分；请分页读取确认后再下结论`);
    }
  } else if (unknownContentDiff || (!respHashEqual && !bodyDiffObserved) || (statusChanged && !meaningfulStatus)) {
    verdict = 'inconclusive';
    if (unknownContentDiff) cautions.push(`响应正文在 ${TRAFFIC_DIFF_BODY_LIMIT}B 读取上限内一致，差异可能位于截断部分；请分页读取确认`);
    else if (statusChanged) cautions.push('状态码不同但未形成权限/成功差异（如 2xx→2xx 且内容无明显变化），需确认与漏洞机理一致');
    else cautions.push('检测到差异信号但无法判定为有效差分，请检查响应正文与对照条件');
  } else {
    verdict = 'no_meaningful_difference';
    cautions.push('baseline 与 proof 响应一致（同状态/同内容）：可能是正常响应、重复页面或通用错误页，不能据此证明漏洞');
    if (authClaim) cautions.push('认证/授权结论若两端响应一致，应重新检查验证请求是否真正改变了身份/权限或参数');
  }
  if (partial) cautions.push(`正文读取上限 ${TRAFFIC_DIFF_BODY_LIMIT}B：哈希与长度按完整正文比较，JSON/文本字段差异仅基于读取范围`);

  return {
    finding_id: toFindingId(input.finding_id),
    verdict,
    auth_claim: authClaim,
    binding_counts: counts,
    baseline: baseSummary,
    proof: proofSummary,
    comparison,
    reasons,
    cautions: [...new Set(cautions)].slice(0, 6),
    suggested_control: null,
  };
}
