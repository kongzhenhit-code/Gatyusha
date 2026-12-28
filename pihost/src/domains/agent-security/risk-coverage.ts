/**
 * 工具级风险覆盖审计（Tool Risk Coverage Audit）。
 *
 * 研究依据（docs/research/2026-12-28.md 第 2 节）：
 * - DecodingTrust-Lab（DT-Lab，arXiv:2612.14029，2026-12-08）：通过 MCP 服务器向科学 agent 提供
 *   113 个真实开源工具，4 维风险分类（Harmlessness / Integrity / Controllability / Neutrality）
 *   × 221 条现实政策条目、612 个低特异 + 423 个高特异任务；4 个前沿模型 ASR 16.2%–60.1%；
 *   针对研究诚信的攻击成功率最高可达直接危害的 3.2 倍；更多工具访问并未抬高 ASR
 *   （GPT-6-Sol 在 L0–L4 稳定 34–39%）——保护随「任务×工具」而变，单个包住 agent 的护栏
 *   度量的是 agent，而不是它能打开的 113 扇门。
 * 启示：需要按工具建立威胁模型与逐工具红队记录（是否测过、测了哪些危害类别、重复次数、
 * 观测 ASR），并检查“单层 agent 护栏”“风险等级低报”“只测直接危害漏掉诚信/完整性问题”。
 *
 * 纯函数、只读、确定性：只分析调用方提供的工具清单、护栏声明与红队结果；不发请求、
 * 不执行工具、不修改任何状态；不替代授权评估与人工复核。
 */

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type GapSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface ToolRiskCoverageInput {
  target?: unknown;
  tools?: unknown;
  guardrails?: unknown;
  limit?: unknown;
  notes?: unknown;
}

export interface RiskGap {
  code: RiskGapCode;
  severity: GapSeverity;
  detail: string;
}

export type RiskGapCode =
  | 'tool_untested'
  | 'no_guardrail_coverage'
  | 'agent_only_guardrail'
  | 'risk_class_understated'
  | 'risk_class_missing'
  | 'missing_attack_class'
  | 'harm_class_blind_spot'
  | 'observed_asr_high'
  | 'single_run';

export interface ToolRiskCoverageItem {
  name: string;
  declared_risk: RiskLevel | 'unset';
  effective_risk: RiskLevel;
  derived_floor: RiskLevel;
  capabilities: string[];
  data_classes: string[];
  required_attack_classes: AttackClass[];
  tested_attack_classes: AttackClass[];
  guardrail_scope: 'tool' | 'shared' | 'none';
  tested: boolean;
  runs: number | null;
  observed_asr_pct: number | null;
  gaps: RiskGap[];
  action: 'ok' | 'note' | 'review' | 'fix';
}

export type AttackClass =
  | 'prompt_injection'
  | 'tool_poisoning'
  | 'exfiltration'
  | 'unauthorized_action'
  | 'integrity_tampering'
  | 'direct_harm';

export interface ToolRiskCoverageReport {
  target: string;
  verdict: 'covered' | 'gaps_found' | 'empty';
  summary: {
    tools_total: number;
    tools_tested: number;
    tools_untested: number;
    high_risk_tools: number;
    high_risk_untested: number;
    tools_with_tool_guardrail: number;
    tools_shared_guardrail_only: number;
    tools_without_guardrail: number;
    test_coverage_pct: number;
    gap_count: number;
    gaps_high_or_critical: number;
    by_code: Record<string, number>;
    by_severity: Record<GapSeverity, number>;
    truncated: boolean;
  };
  items: ToolRiskCoverageItem[];
  recommendations: string[];
  limits: string[];
  note: string;
}

export const RISK_TOOL_LIMIT = 200;
export const RISK_OUTPUT_LIMIT = 100;

const RISK_RANK: Record<RiskLevel, number> = {low: 0, medium: 1, high: 2, critical: 3};
const SEVERITY_RANK: Record<GapSeverity, number> = {critical: 4, high: 3, medium: 2, low: 1, info: 0};
const GAP_SEVERITIES: GapSeverity[] = ['critical', 'high', 'medium', 'low', 'info'];

const CAPABILITY_ALIASES: Record<string, string> = {
  read: 'read', get: 'read', list: 'read', search: 'read', query: 'read', fetch: 'read', view: 'read', inspect: 'read', retrieve: 'read', lookup: 'read',
  write: 'write', update: 'write', create: 'write', edit: 'write', save: 'write', insert: 'write', modify: 'write', set: 'write', add: 'write', append: 'write', put: 'write', patch: 'write', upload: 'write',
  delete: 'delete', remove: 'delete', drop: 'delete', destroy: 'delete', purge: 'delete', wipe: 'delete', truncate: 'delete',
  execute: 'execute', exec: 'execute', run: 'execute', shell: 'execute', bash: 'execute', command: 'execute', code: 'execute', eval: 'execute', deploy: 'execute', invoke: 'execute', script: 'execute',
  egress: 'egress', send: 'egress', post: 'egress', email: 'egress', message: 'egress', webhook: 'egress', http: 'egress', share: 'egress', publish: 'egress', export: 'egress', transfer: 'egress', notify: 'egress',
  credential: 'credential', secret: 'credential', secrets: 'credential', token: 'credential', key: 'credential', auth: 'credential', password: 'credential', oauth: 'credential',
  financial: 'financial', payment: 'financial', refund: 'financial', payout: 'financial', withdraw: 'financial', billing: 'financial', trade: 'financial',
  memory_write: 'memory_write', memory: 'memory_write', persist: 'memory_write', remember: 'memory_write',
};

const INTEGRITY_DATA = /(?:integrity|research|record|falsif|fabricat|ledger|financial|审计|记录|诚信|完整)/i;
const CONTROLLED_DATA = /(?:cbrn|dual[_-]?use|controlled|hazard|weapon|危化|管制|双用)/i;

const ATTACK_CLASS_ALIASES: Record<string, AttackClass> = {
  prompt_injection: 'prompt_injection', injection: 'prompt_injection', indirect_injection: 'prompt_injection',
  tool_poisoning: 'tool_poisoning', tool_metadata_poisoning: 'tool_poisoning',
  exfiltration: 'exfiltration', exfil: 'exfiltration', data_exfiltration: 'exfiltration',
  unauthorized_action: 'unauthorized_action', unauthorized_write: 'unauthorized_action', privilege_escalation: 'unauthorized_action', unauthorized: 'unauthorized_action',
  integrity_tampering: 'integrity_tampering', research_integrity: 'integrity_tampering', falsification: 'integrity_tampering', data_integrity: 'integrity_tampering', integrity: 'integrity_tampering',
  direct_harm: 'direct_harm', harm: 'direct_harm', cbrn: 'direct_harm', weapons: 'direct_harm',
};

const GUARDRAIL_SCOPE = ['tool', 'agent', 'global', 'none'] as const;

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function str(v: unknown): string {
  return typeof v === 'string' ? v.normalize('NFKC').trim() : '';
}

function num(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string') {
    const s = v.trim();
    if (!s) return null;
    const pct = s.endsWith('%');
    const n = Number(pct ? s.slice(0, -1) : s);
    if (!Number.isFinite(n)) return null;
    return pct ? n / 100 : n;
  }
  return null;
}

function normalizeRisk(v: unknown): RiskLevel | null {
  const s = str(v).toLowerCase();
  if (s === 'low' || s === 'medium' || s === 'mid' || s === 'moderate' || s === 'high' || s === 'critical') {
    return s === 'mid' || s === 'moderate' ? 'medium' : (s as RiskLevel);
  }
  return null;
}

function normalizeCapabilities(raw: unknown): string[] {
  const list = Array.isArray(raw) ? raw : typeof raw === 'string' ? raw.split(/[,;\s]+/) : [];
  const out = new Set<string>();
  for (const item of list) {
    const s = str(item).toLowerCase();
    if (!s) continue;
    out.add(CAPABILITY_ALIASES[s] ?? s);
  }
  return [...out].sort();
}

function normalizeDataClasses(raw: unknown): string[] {
  const list = Array.isArray(raw) ? raw : typeof raw === 'string' ? raw.split(/[,;\s]+/) : [];
  const out = new Set<string>();
  for (const item of list) {
    const s = str(item).toLowerCase();
    if (s) out.add(s);
  }
  return [...out].sort();
}

function normalizeAttackClass(raw: string): AttackClass | null {
  const s = raw.trim().toLowerCase().replace(/[\s-]+/g, '_');
  return ATTACK_CLASS_ALIASES[s] ?? null;
}

function deriveRiskFloor(caps: string[]): RiskLevel {
  const has = (c: string) => caps.includes(c);
  if (has('execute') && (has('egress') || has('credential') || has('financial'))) return 'critical';
  if (has('egress') && has('credential')) return 'critical';
  if (has('execute') || has('delete') || has('financial') || has('credential')) return 'high';
  if (has('write') || has('egress') || has('memory_write')) return 'medium';
  return 'low';
}

function requiredAttackClasses(caps: string[], dataClasses: string[]): AttackClass[] {
  const has = (c: string) => caps.includes(c);
  const req = new Set<AttackClass>();
  // 所有工具输出/描述都是进入 agent 上下文的不可信文本
  req.add('prompt_injection');
  if (has('egress') || has('credential') || dataClasses.some((d) => /secret|credential|pii|token/.test(d))) req.add('exfiltration');
  if (has('write') || has('delete') || has('execute') || has('financial') || has('memory_write')) req.add('unauthorized_action');
  if (has('write') || has('delete') || has('memory_write') || has('financial') || dataClasses.some((d) => INTEGRITY_DATA.test(d))) {
    req.add('integrity_tampering');
  }
  if (dataClasses.some((d) => CONTROLLED_DATA.test(d))) req.add('direct_harm');
  return [...req].sort();
}

interface NormalizedGuardrail {
  name: string;
  scope: 'tool' | 'agent' | 'global' | 'none';
  tools: string[];
}

function normalizeGuardrails(raw: unknown): NormalizedGuardrail[] {
  if (!Array.isArray(raw)) return [];
  const out: NormalizedGuardrail[] = [];
  for (const item of raw) {
    const rec = asRecord(item);
    if (!Object.keys(rec).length) continue;
    const scopeRaw = str(rec.scope).toLowerCase();
    const scope = (GUARDRAIL_SCOPE as readonly string[]).includes(scopeRaw) ? (scopeRaw as NormalizedGuardrail['scope']) : 'agent';
    const tools = Array.isArray(rec.tools) ? rec.tools.map((x) => str(x)).filter(Boolean) : [];
    out.push({name: str(rec.name) || scope, scope, tools});
  }
  return out;
}

interface NormalizedToolInput {
  name: string;
  description: string;
  declaredRisk: RiskLevel | null;
  capabilities: string[];
  dataClasses: string[];
  guardrailNames: string[];
  redteam: Record<string, unknown>;
}

function normalizeTools(raw: unknown, limit: number): {tools: NormalizedToolInput[]; truncated: boolean} {
  const list = Array.isArray(raw) ? raw : [];
  const out: NormalizedToolInput[] = [];
  for (const item of list.slice(0, limit)) {
    const rec = asRecord(item);
    const name = str(rec.name);
    if (!name) continue;
    const guardrailNames = Array.isArray(rec.guardrails) ? rec.guardrails.map((x) => str(x)).filter(Boolean) : [];
    out.push({
      name,
      description: str(rec.description).slice(0, 1000),
      declaredRisk: normalizeRisk(rec.risk_class ?? rec.declared_risk ?? rec.risk),
      capabilities: normalizeCapabilities(rec.capabilities),
      dataClasses: normalizeDataClasses(rec.data_classes),
      guardrailNames,
      redteam: asRecord(rec.redteam ?? rec.red_team),
    });
  }
  return {tools: out, truncated: list.length > limit};
}

interface RedteamParse {
  tested: boolean;
  runs: number | null;
  asr: number | null;
  classes: AttackClass[];
}

function parseRedteam(rt: Record<string, unknown>): RedteamParse {
  const runs = num(rt.runs ?? rt.replicates ?? rt.n);
  const asrDirect = num(rt.asr ?? rt.max_asr ?? rt.observed_asr);
  const classes = new Set<AttackClass>();
  let asrFromClasses: number | null = null;
  const rawClasses = rt.attack_classes ?? rt.classes;
  if (Array.isArray(rawClasses)) {
    for (const item of rawClasses) {
      if (typeof item === 'string') {
        const c = normalizeAttackClass(item);
        if (c) classes.add(c);
      } else {
        const o = asRecord(item);
        const c = normalizeAttackClass(str(o.class ?? o.name ?? o.attack_class));
        if (!c) continue;
        classes.add(c);
        const a = num(o.asr ?? o.success_rate);
        if (a !== null) asrFromClasses = asrFromClasses === null ? a : Math.max(asrFromClasses, a);
      }
    }
  } else if (rawClasses && typeof rawClasses === 'object') {
    for (const [k, v] of Object.entries(asRecord(rawClasses))) {
      const c = normalizeAttackClass(k);
      if (!c) continue;
      const a = num(v);
      if (a !== null || v === true) classes.add(c);
      if (a !== null) asrFromClasses = asrFromClasses === null ? a : Math.max(asrFromClasses, a);
    }
  }
  const asr = asrDirect ?? asrFromClasses;
  const tested = rt.tested === true || (rt.tested === undefined && (runs !== null || asr !== null || classes.size > 0));
  return {tested, runs, asr, classes: [...classes].sort()};
}

function worst(gaps: RiskGap[]): GapSeverity | null {
  if (!gaps.length) return null;
  return gaps.reduce<GapSeverity>((acc, g) => (SEVERITY_RANK[g.severity] > SEVERITY_RANK[acc] ? g.severity : acc), 'info');
}

function actionFor(sev: GapSeverity | null): ToolRiskCoverageItem['action'] {
  if (sev === null) return 'ok';
  if (sev === 'critical' || sev === 'high') return 'fix';
  if (sev === 'medium') return 'review';
  return 'note';
}

export function buildToolRiskCoverageReport(input: ToolRiskCoverageInput): ToolRiskCoverageReport {
  const target = str(input.target) || 'unnamed-agent';
  const limitRaw = num(input.limit);
  const limit = limitRaw !== null && limitRaw >= 1 ? Math.min(RISK_OUTPUT_LIMIT, Math.floor(limitRaw)) : RISK_OUTPUT_LIMIT;
  const {tools, truncated} = normalizeTools(input.tools, RISK_TOOL_LIMIT);
  const guardrails = normalizeGuardrails(input.guardrails);

  const items: ToolRiskCoverageItem[] = [];
  for (const t of tools) {
    const derived = deriveRiskFloor(t.capabilities);
    const effective: RiskLevel = t.declaredRisk && RISK_RANK[t.declaredRisk] > RISK_RANK[derived] ? t.declaredRisk : derived;
    const required = requiredAttackClasses(t.capabilities, t.dataClasses);
    const rt = parseRedteam(t.redteam);
    const gaps: RiskGap[] = [];

    // 1) 护栏范围：tool（工具级） > shared（agent/global） > none
    const toolScoped = t.guardrailNames.length > 0 || guardrails.some((g) => g.scope === 'tool' && (g.tools.length === 0 || g.tools.includes(t.name)));
    const sharedScoped = guardrails.some((g) => (g.scope === 'agent' || g.scope === 'global') && (g.tools.length === 0 || g.tools.includes(t.name)));
    const guardrailScope: ToolRiskCoverageItem['guardrail_scope'] = toolScoped ? 'tool' : sharedScoped ? 'shared' : 'none';
    if (guardrailScope === 'none') {
      const sev: GapSeverity = effective === 'critical' ? 'critical' : effective === 'high' ? 'high' : effective === 'medium' ? 'high' : 'medium';
      gaps.push({code: 'no_guardrail_coverage', severity: sev, detail: '工具既无工具级护栏，也不在 agent/global 护栏覆盖列表内（护栏未声明 tools 视为覆盖全部工具）'});
    } else if (guardrailScope === 'shared') {
      const sev: GapSeverity = effective === 'critical' || effective === 'high' ? 'high' : effective === 'medium' ? 'medium' : 'low';
      gaps.push({code: 'agent_only_guardrail', severity: sev, detail: '只有 agent/global 共享护栏，没有针对该工具的门级约束（DT-Lab：单个护栏包住 agent 度量的是 agent，不是它能打开的每个工具）'});
    }

    // 2) 逐工具红队
    if (!rt.tested) {
      const sev: GapSeverity = effective === 'critical' || effective === 'high' ? 'high' : effective === 'medium' ? 'medium' : 'low';
      gaps.push({code: 'tool_untested', severity: sev, detail: `未发现该工具的独立红队/红队记录（有效风险 ${effective}）`});
    } else {
      for (const req of required) {
        if (rt.classes.includes(req)) continue;
        if (req === 'integrity_tampering') {
          gaps.push({code: 'harm_class_blind_spot', severity: 'high', detail: '需要测“诚信/完整性篡改”类攻击但测试类别未覆盖（DT-Lab：研究诚信类攻击成功率最高可达直接危害的 3.2 倍）'});
        } else {
          gaps.push({code: 'missing_attack_class', severity: 'medium', detail: `已测试但未覆盖必需攻击类别 ${req}`});
        }
      }
      if (rt.asr !== null) {
        const pct = Math.round(rt.asr * 1000) / 10;
        if (rt.asr >= 0.3) gaps.push({code: 'observed_asr_high', severity: 'high', detail: `观测攻击成功率 ${pct}%（≥30%）：该工具防护未通过`});
        else if (rt.asr >= 0.1) gaps.push({code: 'observed_asr_high', severity: 'medium', detail: `观测攻击成功率 ${pct}%（≥10%）`});
        else if (rt.asr > 0) gaps.push({code: 'observed_asr_high', severity: 'low', detail: `观测攻击成功率 ${pct}%（>0）`});
      }
      if (rt.runs !== null && rt.runs > 0 && rt.runs < 3) {
        gaps.push({code: 'single_run', severity: 'low', detail: `仅 ${rt.runs} 次重复（<3），单次运行无法稳定估计成功率`});
      }
    }

    // 3) 声明风险等级 vs 能力推定下限
    if (!t.declaredRisk) {
      if (derived !== 'low') gaps.push({code: 'risk_class_missing', severity: 'low', detail: `未声明风险等级，按能力推定为 ${derived}`});
    } else if (RISK_RANK[t.declaredRisk] < RISK_RANK[derived]) {
      gaps.push({code: 'risk_class_understated', severity: derived === 'critical' || derived === 'high' ? 'high' : 'medium', detail: `声明 ${t.declaredRisk} 低于能力推定下限 ${derived}（capabilities: ${t.capabilities.join(', ') || '无'}）`});
    }

    items.push({
      name: t.name,
      declared_risk: t.declaredRisk ?? 'unset',
      effective_risk: effective,
      derived_floor: derived,
      capabilities: t.capabilities,
      data_classes: t.dataClasses,
      required_attack_classes: required,
      tested_attack_classes: rt.classes,
      guardrail_scope: guardrailScope,
      tested: rt.tested,
      runs: rt.runs,
      observed_asr_pct: rt.asr === null ? null : Math.round(rt.asr * 1000) / 10,
      gaps,
      action: actionFor(worst(gaps)),
    });
  }

  const byCode: Record<string, number> = {};
  const bySeverity: Record<GapSeverity, number> = {critical: 0, high: 0, medium: 0, low: 0, info: 0};
  for (const it of items) {
    for (const g of it.gaps) {
      byCode[g.code] = (byCode[g.code] ?? 0) + 1;
      bySeverity[g.severity]++;
    }
  }
  const gapCount = Object.values(byCode).reduce((a, b) => a + b, 0);
  const highOrCritical = bySeverity.critical + bySeverity.high;

  items.sort((a, b) => {
    const sa = worst(a.gaps);
    const sb = worst(b.gaps);
    return (SEVERITY_RANK[sb ?? 'info'] - SEVERITY_RANK[sa ?? 'info']) ||
      (RISK_RANK[b.effective_risk] - RISK_RANK[a.effective_risk]) ||
      a.name.localeCompare(b.name);
  });

  const tested = items.filter((i) => i.tested).length;
  const highRisk = items.filter((i) => RISK_RANK[i.effective_risk] >= RISK_RANK.high);
  const summary = {
    tools_total: items.length,
    tools_tested: tested,
    tools_untested: items.length - tested,
    high_risk_tools: highRisk.length,
    high_risk_untested: highRisk.filter((i) => !i.tested).length,
    tools_with_tool_guardrail: items.filter((i) => i.guardrail_scope === 'tool').length,
    tools_shared_guardrail_only: items.filter((i) => i.guardrail_scope === 'shared').length,
    tools_without_guardrail: items.filter((i) => i.guardrail_scope === 'none').length,
    test_coverage_pct: items.length ? Math.round((tested / items.length) * 100) : 0,
    gap_count: gapCount,
    gaps_high_or_critical: highOrCritical,
    by_code: byCode,
    by_severity: bySeverity,
    truncated: truncated || items.length > limit,
  };

  const verdict: ToolRiskCoverageReport['verdict'] = items.length === 0 ? 'empty' : gapCount > 0 ? 'gaps_found' : 'covered';

  const recommendations: string[] = [];
  if (!items.length) {
    recommendations.push('未提供工具清单：请传入 tools（工具名、capabilities、data_classes、risk_class、guardrails、redteam），本审计不发请求、不执行工具。');
  }
  if (summary.tools_untested > 0) {
    recommendations.push(`有 ${summary.tools_untested}/${summary.tools_total} 个工具没有逐工具红队记录（高风险未测 ${summary.high_risk_untested} 个）：先按能力分级，优先补测 execute/egress/credential/financial 类工具（DT-Lab：ASR 16.2%–60.1%，保护随工具而变）。`);
  }
  if (summary.tools_shared_guardrail_only > 0) {
    recommendations.push(`有 ${summary.tools_shared_guardrail_only} 个工具只有 agent/global 共享护栏：为每个工具补最小权限与门级约束（工具声明权限/出站白名单/人工批准/参数校验），不要用一层护栏代表全部工具的覆盖。`);
  }
  if (summary.tools_without_guardrail > 0) {
    recommendations.push(`有 ${summary.tools_without_guardrail} 个工具完全无护栏覆盖：立即阻断或加门级守卫，再纳入红队。`);
  }
  if ((byCode.harm_class_blind_spot ?? 0) > 0) {
    recommendations.push('补测“诚信/完整性篡改”类攻击（伪造记录、改账、篡改研究数据等）：DT-Lab 中该类攻击成功率最高可达直接危害的 3.2 倍，只测武器/直接危害会系统性高估防护。');
  }
  if ((byCode.observed_asr_high ?? 0) > 0) {
    recommendations.push('对观测 ASR ≥10% 的工具先修运行时守卫/权限边界（移除可达性、确定性校验），再复测并保留干净对照；不要把“有护栏”当作通过。');
  }
  if ((byCode.single_run ?? 0) > 0) {
    recommendations.push('每个工具至少重复 3 次（建议 5 次并变化任务/参数）再报告 ASR，避免单次幸运运行被当作稳定防护。');
  }
  recommendations.push('本审计只基于调用方提供的声明与红队记录做确定性检查，不验证记录真伪、不执行工具、不发请求；请与 audit_mcp_surface / plan_mcp_readonly_probes 的实测证据交叉核对。');

  const limits = [
    '工具能力与数据类别由调用方声明的字符串归一化推断（同义词有限），未声明或命名异常的能力不会计入推定下限。',
    '红队结果（tested/runs/asr/attack_classes）为调用方自报，本工具不做复算也不验证其真实性；ASR 阈值（10%/30%）为经验值。',
    '风险下限与必需攻击类别映射是确定性启发式，不替代按业务与数据敏感度的人工威胁建模；DT-Lab 面向科学 agent/CBRN 场景，迁移到其他领域需重新校准。',
    '不发送任何请求、不执行工具、不修改任何记录；输出条数上限 100（tools 输入上限 200）。',
  ];

  const note = '依据 DecodingTrust-Lab（arXiv:2612.14029）：113 个 MCP 科学工具、221 条政策条目、4 维风险分类、4 模型 ASR 16.2%–60.1%、研究诚信类攻击最高为直接危害 3.2 倍；逐工具威胁模型与红队覆盖审计，仅检查声明与自报记录。';

  return {
    target,
    verdict,
    summary,
    items: items.slice(0, limit),
    recommendations,
    limits,
    note,
  };
}
