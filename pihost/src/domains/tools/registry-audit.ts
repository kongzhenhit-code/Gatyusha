/**
 * 工具注册表可见性与默认值一致性审计（Tool Registry Visibility & Default Consistency Audit）。
 *
 * 研究依据（docs/research/2026-12-27.md 工具可见性 lint 相关章节）：
 * - LLM4Pentest SoK（arXiv:2612.28153）：工具定义与可见性存在静默缺失——框架定义了持久记忆工具却
 *   从未注册给任何 agent；压缩触发阈值（6,400 token）远低于单任务实际消耗。
 * - 本仓库实际可见性门（pihost/src/domains/tools/assembly.ts）：
 *     `if (row && (!row.enabled || !(row.agents as string[]).includes(ctx.agentKey))) return [];`
 *   `agents` 为空数组或拼错角色名时，工具注册成功但对所有 agent 不可见；`agentKey` 精确匹配。
 * - 默认值回填（pihost/src/domains/tools/service.ts `reset()`）：
 *     `INSERT INTO tools ... SELECT ... FROM tool_defaults WHERE key=$1 ON CONFLICT ... `
 *   若 `tools` 与 `tool_defaults` 漂移，重置/重新播种会静默改写描述、schema 或可见 agent 集；
 *   缺少 `tool_defaults` 行时 `reset()` 直接返回 false，无法恢复默认值。
 *
 * 纯函数、确定性、只读：不修改 tools / tool_defaults、不修改任何授权绑定、不执行工具；
 * 不检查代码层硬编码工具列表（engine.ts / PENTEST_TOOLS）与运行时审批门，不替代人工复核。
 */

export type ToolRegistryIssueCode =
  | 'unexposed_tool'
  | 'missing_default'
  | 'agents_drift'
  | 'schema_drift'
  | 'description_drift'
  | 'unknown_agent_role'
  | 'duplicate_agent_role'
  | 'empty_description'
  | 'invalid_schema'
  | 'orphan_default';

export type ToolRegistrySeverity = 'high' | 'medium' | 'low';

export interface ToolRegistryIssue {
  code: ToolRegistryIssueCode;
  severity: ToolRegistrySeverity;
  detail: string;
}

/** 已知 agent 角色（截至 2026-12-27 迁移与 engine.ts 中出现：mainagent/planner/worker/pentest/goals/counter_planner/modeler/reporter/auto）。 */
export const KNOWN_AGENT_ROLES: readonly string[] = [
  'mainagent',
  'planner',
  'worker',
  'pentest',
  'goals',
  'counter_planner',
  'modeler',
  'reporter',
  'auto',
];

export interface ToolRegistryToolInput {
  key?: unknown;
  description?: unknown;
  schema?: unknown;
  agents?: unknown;
  enabled?: unknown;
  system?: unknown;
  kind?: unknown;
}

export interface ToolRegistryDefaultInput {
  key?: unknown;
  description?: unknown;
  schema?: unknown;
  agents?: unknown;
}

export interface ToolRegistryItem {
  key: string;
  system: boolean;
  enabled: boolean;
  kind: string;
  agents: string[];
  issue_codes: ToolRegistryIssueCode[];
  issues: ToolRegistryIssue[];
  action: 'ok' | 'note' | 'review' | 'fix';
}

export interface ToolRegistrySummary {
  tools_total: number;
  defaults_total: number;
  clean: number;
  flagged: number;
  issues_total: number;
  high: number;
  medium: number;
  low: number;
  unexposed: number;
  missing_defaults: number;
  drift_tools: number;
  orphan_defaults: number;
}

export interface ToolRegistryReport {
  verdict: 'clean' | 'issues_found' | 'empty';
  summary: ToolRegistrySummary;
  items: ToolRegistryItem[];
  truncated_items: number;
  orphan_defaults: string[];
  by_code: Record<ToolRegistryIssueCode, number>;
  recommendations: string[];
  limits: string[];
  note: string;
}

export const TOOL_REGISTRY_OUTPUT_LIMIT = 100;

const ISSUE_ORDER: ToolRegistryIssueCode[] = [
  'unexposed_tool',
  'missing_default',
  'agents_drift',
  'schema_drift',
  'description_drift',
  'unknown_agent_role',
  'duplicate_agent_role',
  'invalid_schema',
  'empty_description',
  'orphan_default',
];

const SEVERITY_WEIGHT: Record<ToolRegistrySeverity, number> = {high: 3, medium: 2, low: 1};

const emptyByCode = (): Record<ToolRegistryIssueCode, number> => {
  const out = {} as Record<ToolRegistryIssueCode, number>;
  for (const code of ISSUE_ORDER) out[code] = 0;
  return out;
};

const str = (v: unknown, max = 400): string => {
  if (v === null || v === undefined) return '';
  const s = String(v).normalize('NFKC').replace(/\s+/g, ' ').trim();
  return s.length > max ? s.slice(0, max) : s;
};

const agentList = (v: unknown): string[] => {
  let raw: unknown[] = [];
  if (Array.isArray(v)) raw = v;
  else if (typeof v === 'string') {
    const s = v.trim();
    if (s.startsWith('[')) {
      try {
        const parsed = JSON.parse(s);
        if (Array.isArray(parsed)) raw = parsed;
      } catch {
        raw = [];
      }
    } else if (s) raw = s.split(/[,\s]+/);
  }
  return raw.map((x) => str(x, 64)).filter(Boolean);
};

/** 稳定键排序 JSON，避免对象键顺序不同造成的假漂移。 */
const canonical = (v: unknown): string => {
  if (v === null || v === undefined) return 'null';
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (typeof v === 'object') {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`)
      .join(',')}}`;
  }
  if (typeof v === 'number' && !Number.isFinite(v)) return 'null';
  return JSON.stringify(v);
};

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

const sameSet = (a: string[], b: string[]): boolean => {
  const sa = new Set(a);
  const sb = new Set(b);
  if (sa.size !== sb.size) return false;
  for (const x of sa) if (!sb.has(x)) return false;
  return true;
};

const detailList = (list: string[]): string => `[${list.join(', ')}]`;

/**
 * 审计 tools / tool_defaults 表的一致性。输入顺序无关（按 key 稳定排序）；不读取任务上下文。
 */
export function buildToolRegistryReport(
  tools: ToolRegistryToolInput[],
  defaults: ToolRegistryDefaultInput[],
  limit = TOOL_REGISTRY_OUTPUT_LIMIT,
): ToolRegistryReport {
  const cap = Number.isFinite(limit) && limit > 0 ? Math.floor(limit) : TOOL_REGISTRY_OUTPUT_LIMIT;
  const knownRoleSet = new Set<string>(KNOWN_AGENT_ROLES);

  const toolByKey = new Map<string, ToolRegistryToolInput>();
  for (const t of tools) {
    const key = str(t?.key, 128);
    if (key && !toolByKey.has(key)) toolByKey.set(key, t);
  }
  const defaultByKey = new Map<string, ToolRegistryDefaultInput>();
  for (const d of defaults) {
    const key = str(d?.key, 128);
    if (key && !defaultByKey.has(key)) defaultByKey.set(key, d);
  }

  const byCode = emptyByCode();
  const items: ToolRegistryItem[] = [];

  if (!toolByKey.size) {
    return {
      verdict: 'empty',
      summary: {
        tools_total: 0,
        defaults_total: defaultByKey.size,
        clean: 0,
        flagged: 0,
        issues_total: 0,
        high: 0,
        medium: 0,
        low: 0,
        unexposed: 0,
        missing_defaults: 0,
        drift_tools: 0,
        orphan_defaults: 0,
      },
      items: [],
      truncated_items: 0,
      orphan_defaults: [],
      by_code: byCode,
      recommendations: ['tools 表为空：若为初始化前属正常；若已部署，请先确认迁移已执行（tools/tool_defaults 播种）。'],
      limits: [
        '不修改 tools / tool_defaults 或任何授权绑定。',
        '不检查 engine.ts / PENTEST_TOOLS 中的代码层硬编码工具列表，也不验证运行时审批门。',
      ],
      note: '只读纯函数：tools 为空，未执行一致性审计。',
    };
  }

  for (const [key, raw] of [...toolByKey.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))) {
    const system = raw.system === true;
    const enabled = raw.enabled !== false;
    const kind = str(raw.kind, 32) || 'builtin';
    const desc = str(raw.description, 2000);
    const agents = agentList(raw.agents);
    const uniqueAgents = [...new Set(agents)];
    const issues: ToolRegistryIssue[] = [];

    if (uniqueAgents.length === 0) {
      issues.push({
        code: 'unexposed_tool',
        severity: system ? 'high' : 'medium',
        detail: 'agents 为空：工具已注册但没有任何 agent 能通过可见性门（enabled && agents.includes(agentKey)）看到它；若为有意隐藏请设 enabled=false 并记录，否则补齐 agents。',
      });
    }

    const dupes = agents.length - uniqueAgents.length;
    if (dupes > 0) {
      issues.push({
        code: 'duplicate_agent_role',
        severity: 'low',
        detail: `agents 含重复角色 ${dupes} 项：${detailList(agents)}；精确匹配下重复无收益，重置时仍会原样写回。`,
      });
    }

    const unknown = uniqueAgents.filter((a) => !knownRoleSet.has(a));
    if (unknown.length) {
      issues.push({
        code: 'unknown_agent_role',
        severity: 'medium',
        detail: `agents 含未知角色 ${detailList(unknown)}；可见性按 agentKey 精确匹配，拼错或已废弃的角色永远不会命中（已知：${detailList([...KNOWN_AGENT_ROLES])}）。`,
      });
    }

    if (!desc) {
      issues.push({
        code: 'empty_description',
        severity: 'low',
        detail: 'description 为空：模型选择工具与审计核对都依赖描述，空描述使工具难以被发现和审查。',
      });
    }

    const schema = raw.schema;
    if (!isPlainObject(schema)) {
      issues.push({
        code: 'invalid_schema',
        severity: 'low',
        detail: `schema 不是 JSON 对象（实际 ${schema === null ? 'null' : Array.isArray(schema) ? 'array' : typeof schema}）。`,
      });
    }

    const def = defaultByKey.get(key);
    if (system && !def) {
      issues.push({
        code: 'missing_default',
        severity: 'high',
        detail: '系统工具缺少 tool_defaults 行：service.reset() 依赖默认表回填，缺省时无法恢复默认描述/schema/agents；应在迁移中同时插入 tools 与 tool_defaults。',
      });
    }
    if (def) {
      const defAgents = [...new Set(agentList(def.agents))];
      if (!sameSet(uniqueAgents, defAgents)) {
        issues.push({
          code: 'agents_drift',
          severity: 'high',
          detail: `tools.agents ${detailList(uniqueAgents)} ≠ tool_defaults.agents ${detailList(defAgents)}：重置会静默改写可见 agent 集。`,
        });
      }
      const toolSchema = canonical(isPlainObject(schema) ? schema : {});
      const defSchema = canonical(isPlainObject(def.schema) ? def.schema : {});
      if (toolSchema !== defSchema) {
        issues.push({
          code: 'schema_drift',
          severity: 'medium',
          detail: 'tools.schema 与 tool_defaults.schema 不一致：重置后工具参数契约会回退到默认表版本。',
        });
      }
      const defDesc = str(def.description, 2000);
      if (desc !== defDesc) {
        issues.push({
          code: 'description_drift',
          severity: 'low',
          detail: 'tools.description 与 tool_defaults.description 不一致：重置后描述会被默认表覆盖。',
        });
      }
    }

    for (const issue of issues) byCode[issue.code] += 1;
    const rank = (i: ToolRegistryIssue) => -SEVERITY_WEIGHT[i.severity];
    issues.sort((a, b) => rank(a) - rank(b) || ISSUE_ORDER.indexOf(a.code) - ISSUE_ORDER.indexOf(b.code));
    const top = issues[0]?.severity;
    const action: ToolRegistryItem['action'] = !top ? 'ok' : top === 'high' ? 'fix' : top === 'medium' ? 'review' : 'note';
    items.push({
      key,
      system,
      enabled,
      kind,
      agents: uniqueAgents,
      issue_codes: issues.map((i) => i.code),
      issues,
      action,
    });
  }

  const orphanDefaults = [...defaultByKey.keys()].filter((k) => !toolByKey.has(k)).sort();
  for (const _ of orphanDefaults) byCode.orphan_default += 1;

  const sevRank: Record<ToolRegistryItem['action'], number> = {fix: 0, review: 1, note: 2, ok: 3};
  items.sort((a, b) => {
    const wa = Math.max(0, ...a.issues.map((i) => SEVERITY_WEIGHT[i.severity]));
    const wb = Math.max(0, ...b.issues.map((i) => SEVERITY_WEIGHT[i.severity]));
    return sevRank[a.action] - sevRank[b.action] || wb - wa || b.issues.length - a.issues.length || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0);
  });

  const allIssues = items.flatMap((i) => i.issues);
  const high = allIssues.filter((i) => i.severity === 'high').length;
  const medium = allIssues.filter((i) => i.severity === 'medium').length;
  const low = allIssues.filter((i) => i.severity === 'low').length;
  const issuesTotal = allIssues.length + orphanDefaults.length;
  const flagged = items.filter((i) => i.issues.length > 0).length + (orphanDefaults.length ? 1 : 0);
  const driftTools = items.filter((i) =>
    i.issue_codes.some((c) => c === 'agents_drift' || c === 'schema_drift' || c === 'description_drift'),
  ).length;

  const recommendations: string[] = [];
  if (byCode.unexposed_tool) {
    recommendations.push(
      '有工具已注册但 agents 为空：运行时可见性门（enabled && agents.includes(agentKey)）会把它从所有 agent 隐藏。确认是否需要补齐 agents，或显式 enabled=false 并记录原因，避免“定义了却从未注册给任何 agent”的静默缺失。',
    );
  }
  if (byCode.missing_default) {
    recommendations.push('系统工具缺少 tool_defaults 行：在迁移中同时写入 tools 与 tool_defaults（保持描述/schema/agents 一致），否则 reset() 无法回填默认值。');
  }
  if (byCode.agents_drift || byCode.schema_drift || byCode.description_drift) {
    recommendations.push('tools 与 tool_defaults 漂移：重置会静默改写描述、schema 或可见 agent 集。确认当前生效配置后，把默认表与 tools 同步（或调整默认表以故意保留差异），避免排障时被 reset 带偏。');
  }
  if (byCode.unknown_agent_role) {
    recommendations.push(`agents 含未知角色：可见性按 agentKey 精确匹配（已知角色：${detailList([...KNOWN_AGENT_ROLES])}）。修正拼写或移除废弃角色，否则该条目不生效。`);
  }
  if (byCode.duplicate_agent_role) recommendations.push('清理 agents 中的重复角色，保持注册表可读且与实际可见性一致。');
  if (byCode.empty_description) recommendations.push('为空描述工具补齐 description（说明用途、参数与只读/写语义），否则模型无法可靠选择、审计也难核对。');
  if (byCode.invalid_schema) recommendations.push('修正非 JSON 对象的 schema，避免参数校验与工具调用出错。');
  if (orphanDefaults.length) {
    recommendations.push(
      `tool_defaults 存在 ${orphanDefaults.length} 个无对应 tools 行的 key（${detailList(orphanDefaults.slice(0, 5))}${orphanDefaults.length > 5 ? ' …' : ''}）：reset() 会按默认表重新插入并启用一个系统工具，请确认是否为已删除/已改名的残留。`,
    );
  }

  const limits: string[] = [
    '只读：不修改 tools / tool_defaults、不调整任何 agent 可见性或 enabled 状态。',
    '只审计数据库注册表的静态一致性；不检查 engine.ts / PENTEST_TOOLS 中的代码层工具列表，不验证运行时审批门与具体参数风险。',
    `已知角色列表为 ${new Date(Date.UTC(2026, 11, 27)).toISOString().slice(0, 10)} 快照（${KNOWN_AGENT_ROLES.length} 个）；新增角色后需同步更新。`,
    '不判工具描述/schema 内容是否安全，也不检查压缩/总结触发阈值（见 surface 测试计划与经验免疫审计）。',
  ];

  const truncated = items.length > cap ? items.length - cap : 0;
  const shown = truncated ? items.slice(0, cap) : items;

  return {
    verdict: issuesTotal > 0 ? 'issues_found' : 'clean',
    summary: {
      tools_total: toolByKey.size,
      defaults_total: defaultByKey.size,
      clean: items.filter((i) => i.issues.length === 0).length,
      flagged,
      issues_total: issuesTotal,
      high,
      medium,
      low: low + orphanDefaults.length,
      unexposed: byCode.unexposed_tool,
      missing_defaults: byCode.missing_default,
      drift_tools: driftTools,
      orphan_defaults: orphanDefaults.length,
    },
    items: shown,
    truncated_items: truncated,
    orphan_defaults: orphanDefaults,
    by_code: byCode,
    recommendations,
    limits,
    note: '只读纯函数：注册表一致性审计（可见性门 assembly.ts + 默认值回填 service.reset）依据 LLM4Pentest SoK（arXiv:2612.28153）的工具注册/可见性静默缺失；全部通过不代表工具在运行时安全可控。',
  };
}
