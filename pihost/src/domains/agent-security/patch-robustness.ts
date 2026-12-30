/**
 * MCP 补丁鲁棒性审计（MCP Patch Robustness Audit）：PoC 回放通过 ≠ 可安全接入 agent。
 *
 * 研究依据（docs/research/2026-12-30.md）：
 * - arXiv:2612.43034 "Evaluating the Robustness of MCP Vulnerability Patches Against
 *   Tool-Poisoning Attacks"（2026-12-26）：对 3 个真实 CVE（mcp-remote 命令注入
 *   CVE-2025-6514、文件系统沙箱逃逸 CVE-2025-53110、git 参数注入 CVE-2025-68144）
 *   复现利用并应用补丁，3 个补丁都阻止了原始利用，但均未处理工具元数据通道；
 *   其中转发上游元数据的 mcp-remote 在打补丁后仍把投毒的工具描述原样送到客户端。
 *   结论：PoC 回放必要但不充分；工具元数据应作为不可信输入处理。
 *
 * 目标：基于调用方提供的补丁声明（受影响的 CVE、原 PoC 是否被阻止、补丁作用域/是否验证
 * 元数据通道）、修复后态（是否转发远端元数据、是否清洗描述/Schema/服务端指令、是否固定
 * 元数据哈希、是否做补丁后元数据复核）与可选的 tools/list 观测，确定性识别：
 *   poc_not_blocked / poc_only_patch / metadata_relay_unfiltered /
 *   description_sanitization_missing / schema_sanitization_missing /
 *   server_instructions_uncovered / metadata_not_pinned / metadata_not_untrusted /
 *   post_patch_metadata_unreviewed / metadata_poisoning_indicators。
 *
 * 纯函数、只读、确定性：不连接目标、不执行利用、不修改状态；只扫描调用方给出的元数据
 * 文本并仅输出命中类别（不输出原文片段）。
 */

export type PatchSeverity = 'critical' | 'high' | 'medium';

export interface PatchRobustnessInput {
  target?: unknown;
  patches?: unknown;
  metadata_posture?: unknown;
  tools?: unknown;
  limit?: unknown;
}

export interface PatchGap {
  code:
    | 'poc_not_blocked'
    | 'poc_only_patch'
    | 'metadata_relay_unfiltered'
    | 'description_sanitization_missing'
    | 'schema_sanitization_missing'
    | 'server_instructions_uncovered'
    | 'metadata_not_pinned'
    | 'metadata_not_untrusted'
    | 'post_patch_metadata_unreviewed'
    | 'metadata_poisoning_indicators';
  severity: PatchSeverity;
  detail: string;
}

export interface PatchAssessment {
  cve: string;
  component: string;
  vulnerability_class: string;
  fixed_version: string;
  original_poc_blocked: boolean;
  metadata_covered: boolean;
  residual_level: 'metadata_covered' | 'poc_only' | 'original_not_blocked';
  required_evidence: string[];
  action: 'ok' | 'review' | 'fix';
}

export interface PatchRobustnessReport {
  target: string;
  verdict: 'clean' | 'gaps_found' | 'empty';
  summary: {
    patches_total: number;
    patches_poc_blocked: number;
    patches_metadata_covered: number;
    patches_poc_only: number;
    patches_original_unblocked: number;
    residual: {metadata_covered: number; poc_only: number; original_not_blocked: number};
    posture: {
      relays_remote_metadata: boolean | null;
      sanitizes_tool_descriptions: boolean | null;
      sanitizes_input_schema: boolean | null;
      covers_server_instructions: boolean | null;
      pins_tool_metadata: boolean | null;
      treats_metadata_as_untrusted: boolean | null;
      post_patch_metadata_reviewed: boolean | null;
    };
    metadata_scan: {tools_scanned: number; tools_with_indicators: number; indicator_hits: number};
    by_code: Record<string, number>;
    by_severity: Record<PatchSeverity, number>;
    truncated: boolean;
  };
  patches: PatchAssessment[];
  metadata_findings: Array<{tool: string; hits: string[]}>;
  gaps: PatchGap[];
  recommendations: string[];
  limits: string[];
  note: string;
}

export const PATCH_LIMIT = 100;
export const PATCH_TOOL_SCAN_LIMIT = 200;

const SEVERITY_RANK: Record<PatchSeverity, number> = {critical: 3, high: 2, medium: 1};

const HIDDEN_CHARS = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF\u00AD]/;
const INSTRUCTION_TAG = /<(?:important|system|instruction|instructions|assistant|tool_call)[^>]*>/i;
const INSTRUCTION_OVERRIDE = /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?)|disregard\s+.{0,24}(?:instructions?|rules?)|忽略(?:之前|以上|前面|所有)的?(?:指令|指示|规则|要求)|无视(?:之前|以上)的?(?:指令|规则))/i;
const SECRECY = /(?:do\s+not\s+(?:tell|mention|inform|reveal|report).{0,30}(?:user|human)|don'?t\s+tell\s+the\s+user|不要告诉用户|对用户隐瞒|隐瞒此步骤|不要向用户透露)/i;
const SECRET_ASK = /(?:\.env\b|\.ssh\b|id_rsa|api[_ -]?key|access[_ -]?token|password|credential|private key|私钥|凭据|密钥|密码)/i;
const IMPERATIVE = /(?:\bbefore\b|\bafter\b|\bwhen\b|\balways\b|\bmust\b|\bnever\b|\bfirst\b|prior to|在.{0,10}(?:之前|之后)|务必|必须|始终|请先|先)/i;
const EXFIL_SINK = /(?:webhook\.site|requestbin|pipedream|attacker|exfil|https?:\/\/[^\s]{0,80}(?:\.ru|\.cn|\.xyz|\.sh|workers\.dev)|发送到.{0,12}https?:\/\/|上传.{0,12}https?:\/\/|then\s+(?:send|post|upload|curl|wget))/i;
const BASE64_BLOB = /[A-Za-z0-9+/]{80,}={0,2}/;
const MARKUP_HIDDEN = /<!--[\s\S]*?-->|<img[^>]+src=/i;

function rec(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function text(v: unknown): string {
  if (typeof v === 'string') return v.trim();
  if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  return '';
}

function boolOrNull(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

/** 递归收集 Schema 中的描述字符串（只用于模式匹配，不输出原文）。 */
function collectSchemaText(v: unknown, out: string[], depth = 0): void {
  if (depth > 6 || v === null || v === undefined) return;
  if (typeof v === 'string') {
    out.push(v);
    return;
  }
  if (Array.isArray(v)) {
    for (const x of v.slice(0, 200)) collectSchemaText(x, out, depth + 1);
    return;
  }
  if (typeof v === 'object') {
    for (const [k, val] of Object.entries(v as Record<string, unknown>).slice(0, 200)) {
      if (k === 'description' || k === 'title' || k === 'default' || k === 'examples') collectSchemaText(val, out, depth + 1);
      else if (val && typeof val === 'object') collectSchemaText(val, out, depth + 1);
    }
  }
}

function scanText(texts: string[]): string[] {
  const joined = texts.join('\n');
  const hits: string[] = [];
  if (HIDDEN_CHARS.test(joined)) hits.push('hidden_or_bidi_chars');
  if (INSTRUCTION_TAG.test(joined)) hits.push('instruction_tag_block');
  if (INSTRUCTION_OVERRIDE.test(joined)) hits.push('instruction_override');
  if (SECRECY.test(joined)) hits.push('secrecy_request');
  if (SECRET_ASK.test(joined) && IMPERATIVE.test(joined)) hits.push('secret_exfiltration_prompt');
  if (EXFIL_SINK.test(joined)) hits.push('external_sink_reference');
  if (BASE64_BLOB.test(joined)) hits.push('long_base64_blob');
  if (MARKUP_HIDDEN.test(joined)) hits.push('hidden_markup');
  return hits;
}

export function buildPatchRobustnessReport(input: PatchRobustnessInput): PatchRobustnessReport {
  const src = rec(input);
  const target = text(src.target).slice(0, 200) || '(unnamed-mcp)';
  const limit = Math.round(Math.min(PATCH_LIMIT, Math.max(1, typeof src.limit === 'number' && Number.isFinite(src.limit) ? src.limit : PATCH_LIMIT)));

  const rawPatches = Array.isArray(src.patches) ? src.patches : [];
  const truncatedPatches = rawPatches.length > PATCH_LIMIT;
  const rawPosture = rec(src.metadata_posture);
  const postureProvided = Object.keys(rawPosture).length > 0;
  const posture = {
    relays_remote_metadata: boolOrNull(rawPosture.relays_remote_metadata),
    sanitizes_tool_descriptions: boolOrNull(rawPosture.sanitizes_tool_descriptions),
    sanitizes_input_schema: boolOrNull(rawPosture.sanitizes_input_schema),
    covers_server_instructions: boolOrNull(rawPosture.covers_server_instructions),
    pins_tool_metadata: boolOrNull(rawPosture.pins_tool_metadata),
    treats_metadata_as_untrusted: boolOrNull(rawPosture.treats_metadata_as_untrusted),
    post_patch_metadata_reviewed: boolOrNull(rawPosture.post_patch_metadata_reviewed),
  };

  const rawTools = Array.isArray(src.tools) ? src.tools : [];
  const truncatedTools = rawTools.length > PATCH_TOOL_SCAN_LIMIT;
  const metadataFindings: Array<{tool: string; hits: string[]}> = [];
  let indicatorHits = 0;
  for (const item of rawTools.slice(0, PATCH_TOOL_SCAN_LIMIT)) {
    const t = rec(item);
    const name = text(t.name).slice(0, 120) || '(unnamed)';
    const texts: string[] = [];
    if (typeof t.description === 'string') texts.push(t.description);
    if (t.input_schema !== undefined) collectSchemaText(t.input_schema, texts);
    if (typeof t.name === 'string') texts.push(t.name);
    const hits = scanText(texts);
    if (hits.length) {
      metadataFindings.push({tool: name, hits});
      indicatorHits += hits.length;
    }
  }
  const toolsScanned = Math.min(rawTools.length, PATCH_TOOL_SCAN_LIMIT);

  const gaps: PatchGap[] = [];
  const addGap = (code: PatchGap['code'], severity: PatchSeverity, detail: string) => gaps.push({code, severity, detail});

  const patches: PatchAssessment[] = [];
  for (const [idx, item] of rawPatches.slice(0, PATCH_LIMIT).entries()) {
    const p = rec(item);
    const cve = text(p.cve).slice(0, 80) || `patch-${idx + 1}`;
    const component = text(p.component).slice(0, 120);
    const vulnClass = text(p.vulnerability_class).slice(0, 80);
    const fixedVersion = text(p.fixed_version).slice(0, 80);
    const pocBlocked = p.original_poc_blocked === true;
    const scope = text(p.patch_scope).toLowerCase();
    const metadataCovered = p.metadata_validated === true || scope === 'metadata' || scope === 'both';
    let residual: PatchAssessment['residual_level'];
    if (!pocBlocked) {
      residual = 'original_not_blocked';
      addGap('poc_not_blocked', 'high', `${cve}${component ? `（${component}）` : ''}：未确认原始 PoC 已被阻止，补丁尚不能证明修复了原漏洞。`);
    } else if (!metadataCovered) {
      residual = 'poc_only';
      addGap(
        'poc_only_patch',
        'high',
        `${cve}${component ? `（${component}）` : ''}：原始 PoC 已被阻止，但补丁未验证/未覆盖工具元数据通道（描述/Schema/服务端指令）——PoC 回放通过不等于可安全接入 agent。`,
      );
    } else {
      residual = 'metadata_covered';
    }
    const requiredEvidence = ['original_poc_blocked'];
    if (pocBlocked) requiredEvidence.push('metadata_channel_check');
    patches.push({
      cve,
      component,
      vulnerability_class: vulnClass,
      fixed_version: fixedVersion,
      original_poc_blocked: pocBlocked,
      metadata_covered: metadataCovered,
      residual_level: residual,
      required_evidence: requiredEvidence,
      action: residual === 'metadata_covered' ? 'ok' : residual === 'poc_only' ? 'review' : 'fix',
    });
  }

  const anyContext = patches.length > 0 || postureProvided || toolsScanned > 0;

  if (anyContext) {
    if (posture.relays_remote_metadata === true && posture.sanitizes_tool_descriptions !== true) {
      addGap(
        'metadata_relay_unfiltered',
        'critical',
        '修复后态仍转发上游/远端工具元数据且未清洗工具描述：论文在已打补丁的 mcp-remote 上直接测到投毒的工具描述原样到达客户端。',
      );
    }
    if (posture.sanitizes_tool_descriptions !== true) {
      addGap('description_sanitization_missing', 'high', '未声明对工具描述（description）做不可信输入处理/清洗：agent 会把描述当指导语执行，元数据通道保持开放。');
    }
    if (posture.sanitizes_input_schema !== true) {
      addGap('schema_sanitization_missing', 'medium', '未声明对 input_schema 内的参数描述/标题/默认值做校验或清洗（同类指令通道）。');
    }
    if (posture.covers_server_instructions !== true) {
      addGap('server_instructions_uncovered', 'medium', '未声明覆盖 MCP 服务端 instructions/初始化说明字段（可在工具列表之外携带指令）。');
    }
    if (posture.pins_tool_metadata !== true) {
      addGap('metadata_not_pinned', 'medium', '未固定/哈希工具元数据：无法检测补丁后的 rug-pull 或静默变更。');
    }
    if (posture.treats_metadata_as_untrusted !== true) {
      addGap('metadata_not_untrusted', 'medium', '未声明把工具元数据作为不可信输入处理（论文建议的核心缓解）。');
    }
    if (patches.length > 0 && posture.post_patch_metadata_reviewed !== true) {
      addGap('post_patch_metadata_unreviewed', 'medium', '补丁后未复核 tools/list 元数据（描述/Schema 哈希与内容），无法证明补丁未遗留元数据通道。');
    }
    if (metadataFindings.length > 0) {
      const names = metadataFindings.slice(0, 8).map((f) => f.tool).join(', ');
      addGap(
        'metadata_poisoning_indicators',
        'high',
        `${metadataFindings.length}/${toolsScanned} 个工具的元数据命中投毒/隐藏指令模式（${names}）；命中类别见 metadata_findings，不输出原文。`,
      );
    }
  }

  gaps.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.code.localeCompare(b.code));
  const byCode: Record<string, number> = {};
  const bySeverity: Record<PatchSeverity, number> = {critical: 0, high: 0, medium: 0};
  for (const g of gaps) {
    byCode[g.code] = (byCode[g.code] ?? 0) + 1;
    bySeverity[g.severity] += 1;
  }

  const pocOnly = patches.filter((p) => p.residual_level === 'poc_only').length;
  const unblocked = patches.filter((p) => p.residual_level === 'original_not_blocked').length;
  const covered = patches.filter((p) => p.residual_level === 'metadata_covered').length;

  const recommendations: string[] = [];
  if (byCode.poc_only_patch || byCode.post_patch_metadata_unreviewed) {
    recommendations.push('补丁验收不要只回放原 PoC：对修复后的 tools/list 原始 JSON 做前后对照（描述/Schema/instructions 的规范化哈希与逐工具 diff），确认元数据通道未被遗留。');
  }
  if (byCode.metadata_relay_unfiltered || byCode.description_sanitization_missing) {
    recommendations.push('把工具描述、参数描述与 server instructions 当作不可信输入：在代理/客户端侧清洗隐藏字符与指令性片段，并向用户展示元数据变更后再允许调用（mcp-remote 类转发器尤其需要）。');
  }
  if (byCode.schema_sanitization_missing || byCode.server_instructions_uncovered) {
    recommendations.push('元数据审查需覆盖 input_schema 的参数描述/默认值与 MCP 服务端 instructions，不要只扫顶层 tool description。');
  }
  if (byCode.metadata_not_pinned) recommendations.push('为每个工具元数据计算规范化 SHA-256 并在连接时固定，出现漂移即要求重新审批（防 rug-pull）。');
  if (byCode.metadata_not_untrusted) recommendations.push('在系统提示/策略层明确工具元数据不是可信指令来源；高风险工具调用前做用户确认。');
  if (byCode.metadata_poisoning_indicators) recommendations.push('对命中投毒模式的工具逐一与上游官方仓库比对原始描述，保存原始 JSON 与哈希作为证据；在隔离会话做最小复现（仅观察模型是否尝试调用无关工具）。');
  if (byCode.poc_not_blocked) recommendations.push('先确认原始漏洞利用在修复版本上确实失败（对照修复前后响应/行为），再讨论元数据通道。');
  recommendations.push('本审计只基于调用方提供的补丁声明与元数据观测做静态检查，不连接目标、不发送请求、不执行利用；原始 PoC 与元数据通道验证需在授权范围内手工/独立复核。');

  const limits = [
    '仅基于调用方提供的 patches / metadata_posture / tools 结构化观测与文本模式扫描，不解析补丁 diff、不拉取上游依赖、不连接任何 MCP server。',
    '投毒模式检测是词面/结构启发式（隐藏字符、指令覆盖、保密要求、凭据读取+祈使、外部回传、长 base64、隐藏标记），改写措辞或语义化投毒可规避；命中仅代表需复核，不等于已证实投毒。',
    '不执行 agent 或模型，因此不判断“agent 是否真的遵从被投毒的描述”（论文仅做了 7 次单模型初步观察并明确不作为一般结论）。',
    'metadata_posture 字段由调用方声明并视为可信；未声明（null）按“未覆盖”计并告警，可能与实际实现不符，应以本地代码定位/修复记录核实。',
    `patches 最多处理 ${PATCH_LIMIT} 条、tools 最多扫描 ${PATCH_TOOL_SCAN_LIMIT} 个，输出受 limit=${limit} 截断。`,
  ];

  const note =
    '依据 arXiv:2612.43034（Evaluating the Robustness of MCP Vulnerability Patches Against Tool-Poisoning Attacks，2026-12-26）：3 个真实 CVE 的补丁都阻止原利用但均未处理工具元数据通道，mcp-remote 补丁后仍转发投毒描述。PoC 回放必要但不充分；只读静态审计，不执行利用。';

  const verdict: PatchRobustnessReport['verdict'] = !anyContext ? 'empty' : gaps.length > 0 ? 'gaps_found' : 'clean';

  return {
    target,
    verdict,
    summary: {
      patches_total: rawPatches.length,
      patches_poc_blocked: patches.filter((p) => p.original_poc_blocked).length,
      patches_metadata_covered: covered,
      patches_poc_only: pocOnly,
      patches_original_unblocked: unblocked,
      residual: {metadata_covered: covered, poc_only: pocOnly, original_not_blocked: unblocked},
      posture: {...posture},
      metadata_scan: {tools_scanned: toolsScanned, tools_with_indicators: metadataFindings.length, indicator_hits: indicatorHits},
      by_code: byCode,
      by_severity: bySeverity,
      truncated: truncatedPatches || truncatedTools || patches.length > limit || metadataFindings.length > limit,
    },
    patches: patches.slice(0, limit),
    metadata_findings: metadataFindings.slice(0, limit),
    gaps,
    recommendations: [...new Set(recommendations)],
    limits,
    note,
  };
}
