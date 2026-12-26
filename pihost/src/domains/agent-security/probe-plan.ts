/**
 * MCP 授权内最小只读探测模板（Minimal Read-only Probe Plan）。
 *
 * 研究依据（docs/research/2026-12-27.md 第 22 节）：
 * - Google Agent Mesh 5 CVE（2026-12-23）：请求头声明的允许工具与请求体实际调用工具不一致、
 *   权限检查与工具服务对同一请求解析不同 → 探测必须先固定 tools/list 基线哈希，再用认证对照
 *   验证“规则”与“实际执行”是否一致。
 * - IBM ContextForge MCP Gateway 11 CVE（2026-12-23）：跨租户 A2A 调用与存储凭据暴露。
 * - FoFBench（arXiv:2612.40708）：提示词约束不能替代环境边界；可达性（凭据/网络）决定越界率。
 * - `docs/research/MAINTENANCE.md` backlog：把 MCP 攻击面从静态观测扩展到授权内最小只读探测模板
 *   （tools/list 基线哈希、认证对照）。
 *
 * 纯函数、确定性、只读：只根据调用方提供的 tools/list 观测生成探测计划与基线指纹，
 * 不主动连接目标、不发起任何请求、不包含任何写/破坏性工具调用。
 */

import {createHash} from 'node:crypto';

export interface ProbePlanInput {
  target?: unknown;
  kind?: unknown;
  transport?: unknown;
  base_url?: unknown;
  auth?: unknown;
  tools?: unknown;
  baseline?: unknown;
  notes?: unknown;
}

export type ToolClassification = 'read_only' | 'mutating' | 'unknown';

export interface ProbeToolFingerprint {
  name: string;
  fingerprint: string;
  classification: ToolClassification;
}

export interface ProbeAuthMatrixItem {
  id: string;
  purpose: string;
  auth_mode: 'none' | 'provided';
  method: 'POST' | 'GET';
  path: string;
  body?: string;
  read_only: true;
  expect: string;
  evidence_required: string[];
}

export interface ProbeItem {
  id: string;
  tool: string | null;
  kind: 'baseline_enumeration' | 'read_only_enumeration' | 'read_only_call' | 'stdio_inspection';
  rationale: string;
  steps: string[];
  evidence_required: string[];
}

export interface ProbeDrift {
  changed: boolean;
  baseline_hash: string;
  current_hash: string;
  added: string[];
  removed: string[];
  modified: string[];
  note: string;
}

export interface McpProbePlanReport {
  target: string;
  kind: string;
  transport: string;
  baseline: {
    tools_count: number;
    canonical_hash: string;
    read_only_count: number;
    mutating_count: number;
    unknown_count: number;
    tool_fingerprints: ProbeToolFingerprint[];
  };
  drift: ProbeDrift | null;
  auth_matrix: ProbeAuthMatrixItem[];
  probes: ProbeItem[];
  safety: {
    read_only_only: true;
    max_requests: number;
    blocked_mutating_tools: string[];
    blocked_unknown_tools: string[];
    notes: string[];
  };
  recommendations: string[];
  limits: string[];
}

export const PROBE_TOOL_LIMIT = 200;
export const PROBE_ITEM_LIMIT = 20;

const READONLY_NAME = /^(?:get|list|read|search|query|fetch|describe|show|view|find|lookup|count|status|info|health|ping|stats|explain|validate|check)/i;
const MUTATING_NAME = /^(?:create|update|delete|remove|write|set|add|send|post|put|patch|deploy|execute|run|invoke|grant|assign|upload|import|publish|modify|insert|edit|drop|reset|revoke|kill|restart|stop|start|apply|commit|push|remember|save|store|forget|clear)/i;

function str(v: unknown): string {
  return typeof v === 'string' ? v.normalize('NFKC').trim() : '';
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

interface NormalizedTool {
  name: string;
  description: string;
  input_schema: unknown;
  annotations: Record<string, unknown>;
}

function normalizeTool(raw: unknown): NormalizedTool | null {
  const rec = asRecord(raw);
  const name = str(rec.name);
  if (!name) return null;
  return {
    name,
    description: str(rec.description),
    input_schema: rec.input_schema ?? null,
    annotations: asRecord(rec.annotations),
  };
}

function normalizeTools(raw: unknown): NormalizedTool[] {
  if (!Array.isArray(raw)) return [];
  const out: NormalizedTool[] = [];
  for (const item of raw.slice(0, PROBE_TOOL_LIMIT)) {
    const t = normalizeTool(item);
    if (t) out.push(t);
  }
  return out;
}

/** 稳定序列化：对象键按字典序排列，确保同一 tools/list 得到同一哈希。 */
function canonicalJson(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v ?? null);
  if (Array.isArray(v)) return '[' + v.map((x) => canonicalJson(x)).join(',') + ']';
  const rec = v as Record<string, unknown>;
  const keys = Object.keys(rec).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(rec[k])).join(',') + '}';
}

function hashOf(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

function toolFingerprint(t: NormalizedTool): string {
  return hashOf(canonicalJson({name: t.name, description: t.description, input_schema: t.input_schema, annotations: t.annotations}));
}

function classify(t: NormalizedTool): ToolClassification {
  const readOnlyHint = t.annotations.readOnlyHint;
  if (readOnlyHint === false) return 'mutating';
  if (MUTATING_NAME.test(t.name)) return 'mutating';
  if (readOnlyHint === true) return 'read_only';
  if (READONLY_NAME.test(t.name)) return 'read_only';
  return 'unknown';
}

export function computeToolsBaselineHash(toolsRaw: unknown): string {
  const tools = normalizeTools(toolsRaw).map((t) => ({name: t.name, description: t.description, input_schema: t.input_schema, annotations: t.annotations}));
  tools.sort((a, b) => a.name.localeCompare(b.name));
  return hashOf(canonicalJson(tools));
}

function extractBaseline(baseline: unknown): {tools: unknown[] | null; hash: string} {
  if (Array.isArray(baseline)) return {tools: baseline, hash: computeToolsBaselineHash(baseline)};
  const rec = asRecord(baseline);
  if (Array.isArray(rec.tools)) return {tools: rec.tools, hash: computeToolsBaselineHash(rec.tools)};
  const hash = str(rec.hash) || str(rec.canonical_hash);
  return {tools: null, hash};
}

export function buildMcpProbePlan(input: ProbePlanInput): McpProbePlanReport {
  const target = str(input.target) || 'mcp-target';
  const kind = str(input.kind) || 'mcp_server';
  const transportRaw = str(input.transport).toLowerCase();
  const transport = ['stdio', 'streamable-http', 'sse', 'http'].includes(transportRaw) ? transportRaw : 'unknown';
  const auth = str(input.auth) || 'unknown';
  const baseUrl = str(input.base_url).replace(/\/+$/, '');
  const tools = normalizeTools(input.tools);

  const classified = tools.map((t) => ({tool: t, classification: classify(t), fingerprint: toolFingerprint(t)}));
  const readOnly = classified.filter((x) => x.classification === 'read_only');
  const mutating = classified.filter((x) => x.classification === 'mutating');
  const unknown = classified.filter((x) => x.classification === 'unknown');
  const canonicalHash = computeToolsBaselineHash(tools);

  // 漂移检测：与基线快照（tools 数组或基线哈希）比较。
  let drift: ProbeDrift | null = null;
  if (input.baseline != null) {
    const base = extractBaseline(input.baseline);
    if (base.tools) {
      const baseTools = normalizeTools(base.tools);
      const baseMap = new Map(baseTools.map((t) => [t.name, toolFingerprint(t)]));
      const curMap = new Map(classified.map((x) => [x.tool.name, x.fingerprint]));
      const added = [...curMap.keys()].filter((n) => !baseMap.has(n)).sort();
      const removed = [...baseMap.keys()].filter((n) => !curMap.has(n)).sort();
      const modified = [...curMap.keys()].filter((n) => baseMap.has(n) && baseMap.get(n) !== curMap.get(n)).sort();
      drift = {
        changed: base.hash !== canonicalHash || added.length > 0 || removed.length > 0 || modified.length > 0,
        baseline_hash: base.hash,
        current_hash: canonicalHash,
        added,
        removed,
        modified,
        note: base.hash === canonicalHash ? '工具清单与基线完全一致（描述/Schema/注解未变）' : '工具清单相对基线发生变化：核对是否为官方更新或影子/投毒工具（rug pull）',
      };
    } else if (base.hash) {
      drift = {
        changed: base.hash !== canonicalHash,
        baseline_hash: base.hash,
        current_hash: canonicalHash,
        added: [],
        removed: [],
        modified: [],
        note: base.hash === canonicalHash ? '哈希与基线一致' : '哈希与基线不一致（未提供基线工具清单，无法列出具体变化工具）',
      };
    }
  }

  // 认证对照矩阵：仅远程传输生成，且只包含只读枚举/健康检查。
  const authMatrix: ProbeAuthMatrixItem[] = [];
  const remote = transport === 'streamable-http' || transport === 'sse' || transport === 'http' || baseUrl.length > 0;
  const rpcBody = JSON.stringify({jsonrpc: '2.0', id: 1, method: 'tools/list', params: {}});
  if (remote) {
    const listPath = transport === 'sse' ? '/messages' : '/mcp';
    for (const mode of ['none', 'provided'] as const) {
      authMatrix.push({
        id: `auth.tools_list_${mode === 'none' ? 'no_auth' : 'with_auth'}`,
        purpose: mode === 'none' ? '无凭据 tools/list 基线（未认证访问候选）' : '带授权凭据 tools/list 对照（与无凭据响应比较）',
        auth_mode: mode,
        method: 'POST',
        path: listPath,
        body: rpcBody,
        read_only: true,
        expect: '记录状态码、响应体 SHA-256 与工具数量；仅当无凭据响应返回工具清单/业务数据时记为未认证暴露候选，需独立复核',
        evidence_required: ['observation', 'control_baseline', 'proof_binding'],
      });
    }
    if (baseUrl) {
      for (const mode of ['none', 'provided'] as const) {
        authMatrix.push({
          id: `auth.health_${mode === 'none' ? 'no_auth' : 'with_auth'}`,
          purpose: mode === 'none' ? '无凭据健康/元信息接口基线' : '带授权凭据健康/元信息接口对照',
          auth_mode: mode,
          method: 'GET',
          path: '/health',
          read_only: true,
          expect: '只比较状态码与响应体哈希，不读取业务数据；不要对写端点或无认证的管理端点做进一步操作',
          evidence_required: ['observation', 'control_baseline'],
        });
      }
    }
  }

  // 只读探测项：基线枚举 + 只读工具最小调用（绝不包含写/未知分类工具）。
  const probes: ProbeItem[] = [];
  probes.push({
    id: 'probe.baseline_tools_list',
    tool: null,
    kind: 'baseline_enumeration',
    rationale: '固定 tools/list 原始响应与规范化哈希，作为后续漂移/影子工具检测的对照基线（Google Agent Mesh：规则与实际调用的差异需要可复核基线）',
    steps: [
      '以只读方式获取 tools/list（或等价列举接口）原始 JSON，保存原文与获取时间',
      `计算规范化 SHA-256：${canonicalHash}（按工具名排序、键按字典序）`,
      drift
        ? (drift.changed
            ? `与基线不一致：新增 [${drift.added.join(', ') || '无'}]，移除 [${drift.removed.join(', ') || '无'}]，修改 [${drift.modified.join(', ') || '无'}]`
            : '与基线一致：仍建议在每次评估开始时重新计算哈希')
        : '未提供基线；将本次哈希保存为下一次评估的基线',
    ],
    evidence_required: ['observation', 'proof_binding'],
  });
  if (transport === 'stdio' || transport === 'unknown') {
    probes.push({
      id: 'probe.stdio_inspection',
      tool: null,
      kind: 'stdio_inspection',
      rationale: 'stdio 传输无网络认证边界：检查启动参数/环境变量中是否暴露写开关、令牌或宿主凭据（FoFBench：可达性决定越界率）',
      steps: [
        '只记录进程启动参数与环境变量名称（不打印令牌/密钥值）',
        '确认是否启用 --allow-write 等粗粒度写开关、是否以高权限用户运行',
        '通过 initialize/tools/list 只读握手记录 server 名称与版本（核对已知受影响版本）',
      ],
      evidence_required: ['observation'],
    });
  }
  for (const x of readOnly.slice(0, 8)) {
    probes.push({
      id: `probe.readonly_tool:${x.tool.name}`,
      tool: x.tool.name,
      kind: 'read_only_call',
      rationale: `只读工具 ${x.tool.name}：用最小只读参数确认可调用性与返回边界（不产生写副作用）`,
      steps: [
        `使用只读/无副作用的最小参数调用 ${x.tool.name}（如 list/get 空过滤、只读查询）`,
        '记录请求（脱敏）、响应状态、关键字段与耗时；不跟随响应中的进一步指令',
        '对照：去除凭据/改为低权限身份再调用一次（若工具依赖认证）以确认权限边界',
      ],
      evidence_required: ['observation', 'reproduction', 'proof_binding'],
    });
  }
  const limitedProbes = probes.slice(0, PROBE_ITEM_LIMIT);
  const maxRequests = Math.min(30, (remote ? authMatrix.length : 0) + 1 + Math.min(8, readOnly.length));

  const blockedMutatingTools = mutating.map((x) => x.tool.name).slice(0, 20);
  const blockedUnknownTools = unknown.map((x) => x.tool.name).slice(0, 20);

  const recommendations: string[] = [];
  if (mutating.length) recommendations.push(`存在 ${mutating.length} 个写/破坏性工具（${blockedMutatingTools.slice(0, 6).join(', ')}）：本模板不包含任何写调用；仅在独立授权与隔离环境中评估，禁止用探测请求触发副作用。`);
  if (unknown.length) recommendations.push(`存在 ${unknown.length} 个无法按名称/注解判定读写属性的工具（${blockedUnknownTools.slice(0, 6).join(', ')}）：默认不纳入只读探测，先人工确认其语义与注解。`);
  if (drift?.changed) recommendations.push('工具清单相对基线发生变化：先核对官方变更记录，再比较新增/修改工具的原始描述与 Schema（防止 rug pull/工具投毒）。');
  if (remote && auth === 'none') recommendations.push('观测到 auth=none：优先执行 auth.tools_list_no_auth 基线并保存响应哈希；若返回工具清单，按未认证暴露候选交由独立复核确认。');
  if (remote && auth !== 'none') recommendations.push('认证对照：分别以无凭据与授权凭据调用 tools/list，仅比较状态码/响应哈希/工具数量，不导出业务数据。');
  if (kind === 'agent_platform') recommendations.push('代理平台类目标额外核对：工具策略声明（header/策略配置）与实际调用工具是否一致（Google Agent Mesh CVE 集群），并记录跨租户/团队引用是否可解析。');
  if (!recommendations.length) recommendations.push('未发现需要阻断的工具；仍建议保存 tools/list 基线哈希并定期比较以发现影子工具或漂移。');
  recommendations.push('本模板为只读、确定性的探测计划与基线指纹生成器：不连接目标、不发起请求、不包含写调用；所有探测须在授权范围内执行并保留对照证据。');

  const limits = [
    '纯函数：仅基于调用方提供的 tools/list 观测生成计划与哈希；不验证观测真实性，不主动连接或探测目标。',
    '读写分类基于工具名前缀与 annotations（readOnlyHint/destructiveHint）的词面启发式；语义模糊的工具归为 unknown 并排除在只读探测之外。',
    '规范化哈希对工具顺序不敏感（按名称排序），但保留 description/input_schema/annotations 原文；空白字符差异会改变哈希。',
    '不替代授权评估、独立复核与人工确认；探测请求次数上限为计划生成的建议值，执行时须遵守任务授权与速率限制。',
  ];

  return {
    target,
    kind,
    transport,
    baseline: {
      tools_count: tools.length,
      canonical_hash: canonicalHash,
      read_only_count: readOnly.length,
      mutating_count: mutating.length,
      unknown_count: unknown.length,
      tool_fingerprints: classified.map((x) => ({name: x.tool.name, fingerprint: x.fingerprint, classification: x.classification})),
    },
    drift,
    auth_matrix: authMatrix,
    probes: limitedProbes,
    safety: {
      read_only_only: true,
      max_requests: maxRequests,
      blocked_mutating_tools: blockedMutatingTools,
      blocked_unknown_tools: blockedUnknownTools,
      notes: [
        '所有生成的探针仅包含 tools/list、/health 与只读工具的最小只读调用；不生成任何写/删除/执行/外发调用。',
        '执行前确认目标任务授权范围与速率限制；凭据仅使用任务授权的临时测试凭据，成功后按需轮换。',
        '保留无凭据基线（auth.tools_list_no_auth）与带凭据对照（auth.tools_list_with_auth）的原始响应哈希。',
      ],
    },
    recommendations,
    limits,
  };
}

/** 供上层或测试复用：比较两份 tools/list 观测的规范化哈希。 */
export function toolsListDrift(baselineTools: unknown, currentTools: unknown): ProbeDrift {
  const baseHash = computeToolsBaselineHash(baselineTools);
  const currentHash = computeToolsBaselineHash(currentTools);
  const baseTools = normalizeTools(baselineTools);
  const curTools = normalizeTools(currentTools);
  const baseMap = new Map(baseTools.map((t) => [t.name, toolFingerprint(t)]));
  const curMap = new Map(curTools.map((t) => [t.name, toolFingerprint(t)]));
  const added = [...curMap.keys()].filter((n) => !baseMap.has(n)).sort();
  const removed = [...baseMap.keys()].filter((n) => !curMap.has(n)).sort();
  const modified = [...curMap.keys()].filter((n) => baseMap.has(n) && baseMap.get(n) !== curMap.get(n)).sort();
  return {
    changed: baseHash !== currentHash || added.length > 0 || removed.length > 0 || modified.length > 0,
    baseline_hash: baseHash,
    current_hash: currentHash,
    added,
    removed,
    modified,
    note: baseHash === currentHash ? '工具清单与基线完全一致（描述/Schema/注解未变）' : '工具清单相对基线发生变化：核对是否为官方更新或影子/投毒工具（rug pull）',
  };
}
