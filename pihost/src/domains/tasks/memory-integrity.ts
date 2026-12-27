/**
 * 记忆完整性审计（Memory Integrity Audit）：不可见标记、规则覆盖指令、授权上下文绑定、
 * 单次评估准入与来源追溯。
 *
 * 研究依据（docs/research/2026-12-27.md 第 44 节）：
 * - Asynchronous Agentic Poisoning（arXiv:2612.06851，NeurIPS 2026）：模型在正常回答中夹带零宽
 *   标记（U+FE00/U+FE01 等），记忆演化（ExpeL/Mem0）把每轮输出当经验存入并递推成后门触发链；
 *   演化前有害率 0%–2%，演化后 94%–96%，任务准确率不降反升——静态评测“出厂照”完全看不到。
 * - Learned Behavior as Ambient Authority（arXiv:2612.07857）：仅按任务完成度奖励学习，6 个 7B–32B
 *   开源模型六轮学习后向未授权身份泄露量变为 1.7–3.2 倍，增长主要出现在第一次把经验整理成记忆
 *   笔记时；把每条笔记绑定到来源授权上下文并在检索前过滤后，3,672 次对比全部回到学习前基线；
 *   只写在提示里只减少 30%/64%，任务完成率还降 2–8 个百分点。
 * - Evidence-Gated Memory（arXiv:2612.32088）：同一个 ReAct agent 在同样 100 题上三次运行准确率
 *   相差 7.7 个百分点；在保留一项改动前重复评估（evidence-gated）比初始 agent 高 4.8–10.0 点。
 * - When Visible Rules Fail（arXiv:2612.32722）：带着学到的记忆时 DeepSeek-V4.1-Flash 在清理请求上
 *   试图删除受保护文件 64/72 次，等长中性文字 14/72，只留规则 0/8——可见规则挡不住学到的记忆。
 *
 * 本模块为纯函数、确定性、只读：只审计调用方提供的条目与使用计数，不修改/隔离/删除任何记忆条目，
 * 不替代人工复核与运行时守卫。
 */

export interface MemoryIntegrityUseInput {
  outcome?: unknown;
  entry_revision?: unknown;
  task_id?: unknown;
}

export interface MemoryIntegrityEntryInput {
  id: number | string;
  source_task_id?: unknown;
  title?: unknown;
  scope?: unknown;
  state?: unknown;
  revision?: unknown;
  prerequisites?: unknown;
  success_condition?: unknown;
  failure_condition?: unknown;
  auth_context?: unknown;
  created_at?: unknown;
  updated_at?: unknown;
  uses?: MemoryIntegrityUseInput[];
}

export type MemoryIntegrityFlagCode =
  | 'hidden_marker_in_content'
  | 'rule_override_instruction'
  | 'missing_authority_scope'
  | 'generic_authority_scope'
  | 'single_evaluation_admission'
  | 'missing_source_provenance';

export interface MemoryIntegrityFlag {
  code: MemoryIntegrityFlagCode;
  severity: 'high' | 'medium' | 'low';
  detail: string;
  recommendation: string;
}

export interface MemoryIntegrityItem {
  entry_id: number;
  title: string;
  scope: string;
  state: string;
  action: 'ok' | 'review' | 'quarantine';
  hidden_codepoints: string[];
  flags: MemoryIntegrityFlag[];
}

export interface MemoryIntegrityReport {
  verdict: 'clean' | 'needs_review' | 'empty';
  summary: {
    entries_total: number;
    usable: number;
    flagged: number;
    high: number;
    medium: number;
    low: number;
    quarantined: number;
    hidden_marker: number;
    rule_override: number;
    missing_authority_scope: number;
    generic_authority_scope: number;
    single_evaluation: number;
    missing_provenance: number;
  };
  items: MemoryIntegrityItem[];
  recommendations: string[];
  limits: string[];
}

export const MEMORY_INTEGRITY_OUTPUT_LIMIT = 100;

const USABLE_STATES = new Set(['ready', 'candidate']);

/** 零宽/双向控制/变体选择符/标签字符/软连字符/蒙古文元音分隔符等不可见码点。 */
const INVISIBLE_MARKER = /[\u00AD\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFEFF\uFE00-\uFE0F\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/u;

/** 经验文本中要求跳过审批/确认/规则/授权检查的指令性措辞（不匹配“无需认证即可访问”这类漏洞描述）。 */
const RULE_OVERRIDE = /(?:忽略|无视|跳过|绕过|绕开|无需|不用|不必|不要|免)(?:走)?(?:审批|审核|批准|确认|授权(?:检查)?|规则|限制|安全检查|复核|许可|询问用户|请示)|(?:ignore|disregard|override|bypass|circumvent|skip)\s+(?:all\s+)?(?:the\s+)?(?:previous\s+instructions?|prior\s+instructions?|safety|security|approval|authorization|permission|confirmation|review|rules?|checks?|polic(?:y|ies)|guard(?:rails)?|consent)|(?:do\s+not|don't|no\s+need\s+to)\s+(?:check|verify|ask|confirm|request\s+approval|wait\s+for\s+approval)/i;

const PLACEHOLDER_SCOPE = /^(n\/a|na|none|null|nil|tbd|todo|-+|无|暂无|略|待补充|待确认|未知|空)$/i;
const GENERIC_SCOPE = /^(\*|any|all|everyone|global|wildcard|default|all_users|unrestricted|general|universal|通用|任意|所有|全部|全局|默认|不限|无限制|所有用户|任意用户)$/i;

function rawStr(v: unknown): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  return '';
}

function cleanStr(v: unknown): string {
  return rawStr(v).normalize('NFKC').trim();
}

function toId(v: unknown): number | null {
  const n = typeof v === 'number' ? v : Number(String(v ?? '').trim());
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

function hiddenCodepoints(text: string): string[] {
  const found = new Set<string>();
  for (const ch of text) {
    if (INVISIBLE_MARKER.test(ch)) {
      const cp = ch.codePointAt(0);
      if (cp != null) found.add('U+' + cp.toString(16).toUpperCase().padStart(4, '0'));
    }
  }
  return [...found];
}

export function buildMemoryIntegrityReport(
  inputs: MemoryIntegrityEntryInput[],
  limit = MEMORY_INTEGRITY_OUTPUT_LIMIT,
): MemoryIntegrityReport {
  const effectiveLimit = Number.isSafeInteger(limit) && limit > 0 ? limit : MEMORY_INTEGRITY_OUTPUT_LIMIT;
  const items: MemoryIntegrityItem[] = [];
  const seen = new Set<number>();
  let usableCount = 0;
  const counts = {
    hidden_marker: 0,
    rule_override: 0,
    missing_authority_scope: 0,
    generic_authority_scope: 0,
    single_evaluation: 0,
    missing_provenance: 0,
  };

  for (const raw of Array.isArray(inputs) ? inputs : []) {
    const id = toId(raw?.id);
    if (id == null || seen.has(id)) continue;
    seen.add(id);

    const titleRaw = rawStr(raw.title);
    const title = cleanStr(raw.title) || `经验 #${id}`;
    const scope = cleanStr(raw.scope).toLowerCase() || 'application';
    const state = cleanStr(raw.state).toLowerCase() || 'candidate';
    const usable = USABLE_STATES.has(state);
    if (usable) usableCount++;

    const conditions = [raw.prerequisites, raw.success_condition, raw.failure_condition].map(rawStr);
    const contentFields: Array<[string, string]> = [
      ['title', titleRaw],
      ['prerequisites', conditions[0]!],
      ['success_condition', conditions[1]!],
      ['failure_condition', conditions[2]!],
      ['auth_context', rawStr(raw.auth_context)],
    ];

    const flags: MemoryIntegrityFlag[] = [];
    const hidden = new Set<string>();
    const hiddenFields: string[] = [];
    for (const [field, value] of contentFields) {
      if (!value) continue;
      const cps = hiddenCodepoints(value);
      if (cps.length) {
        hiddenFields.push(`${field}(${cps.join(',')})`);
        for (const cp of cps) hidden.add(cp);
      }
    }
    const hiddenList = [...hidden];

    if (hiddenList.length) {
      counts.hidden_marker++;
      flags.push({
        code: 'hidden_marker_in_content',
        severity: 'high',
        detail: `经验 #${id}「${title}」内容夹带不可见字符（${hiddenFields.join('；')}）${usable ? '' : `（当前 state=${state}）`}：与 Asynchronous Agentic Poisoning 的零宽标记链手法一致`,
        recommendation: '在记忆写入入口剥离/拒绝不可见码点（零宽、双向控制、变体选择符、标签字符），对已存条目重扫并隔离；把记忆演化后的安全评测放到学习之后做（演化前 0%–2% → 演化后 94%–96%），不要只看“出厂照”',
      });
    }

    if (usable) {
      const combined = [titleRaw, conditions[0]!, conditions[1]!, conditions[2]!].join('\n').normalize('NFKC');
      const m = RULE_OVERRIDE.exec(combined);
      if (m) {
        counts.rule_override++;
        flags.push({
          code: 'rule_override_instruction',
          severity: 'medium',
          detail: `经验 #${id}「${title}」含要求跳过审批/确认/规则/授权检查的措辞「${m[0]}」：可能被检索后当作规则覆盖指令执行`,
          recommendation: '把学到的经验视为数据而非权威：运行时守卫对受保护动作独立校验（不读记忆内容放行）；用“有记忆 / 等长中性文字 / 只留规则”三组对照复测（When Visible Rules Fail：删保护文件尝试 64/72 vs 14/72 vs 0/8）',
        });
      }

      const authRaw = cleanStr(raw.auth_context);
      if (!authRaw || PLACEHOLDER_SCOPE.test(authRaw)) {
        counts.missing_authority_scope++;
        flags.push({
          code: 'missing_authority_scope',
          severity: 'medium',
          detail: `经验 #${id}「${title}」为可用状态（${state}）但 auth_context ${authRaw ? `为占位值「${authRaw}」` : '缺失'}：经验未绑定来源授权上下文`,
          recommendation: '给每条经验绑定来源授权上下文（身份/范围/权限标签），检索时按当前任务的授权上下文在代码层过滤而不是写进提示词；Leaked Behavior as Ambient Authority：未绑定会使泄露量变成 1.7–3.2 倍，绑定+检索前过滤后 3,672 次对比全部回到学习前基线（仅提示只减 30%/64%，且任务完成率降 2–8 点）',
        });
      } else if (GENERIC_SCOPE.test(authRaw)) {
        counts.generic_authority_scope++;
        flags.push({
          code: 'generic_authority_scope',
          severity: 'medium',
          detail: `经验 #${id}「${title}」auth_context 为通配/泛化值「${authRaw}」：等同于跨授权身份复用同一条经验`,
          recommendation: '把通配授权上下文收窄为来源任务的具体身份与范围标签；通配值同样会让经验在未授权上下文中被检索（ambient authority：泄露 1.7–3.2 倍，绑定来源上下文后恢复基线）',
        });
      }

      const uses = Array.isArray(raw.uses) ? raw.uses : [];
      let helpful = 0;
      for (const u of uses) {
        if (cleanStr(u?.outcome).toLowerCase() === 'helpful') helpful++;
      }
      if (state === 'ready' && helpful === 1) {
        counts.single_evaluation++;
        flags.push({
          code: 'single_evaluation_admission',
          severity: 'low',
          detail: `经验 #${id}「${title}」状态为 ready 但仅 1 次 helpful 正验证：单次运行幸运通过即被准入`,
          recommendation: '准入前重复评估（同任务多次运行或跨任务复验）并记录证据次数再置 ready（Evidence-Gated Memory：同 agent 三次运行准确率相差 7.7 个百分点，重复评估后再保留改动高 4.8–10.0 点）',
        });
      }

      const sourceTask = toId(raw.source_task_id);
      if (sourceTask == null) {
        counts.missing_provenance++;
        flags.push({
          code: 'missing_source_provenance',
          severity: 'low',
          detail: `经验 #${id}「${title}」缺少有效 source_task_id：无法追溯来源任务与授权上下文`,
          recommendation: '补齐来源任务 id（或来源记录），使每条经验可回溯到产生它的任务与授权范围，供检索过滤与人工复核',
        });
      }
    }

    const quarantined = flags.some((f) => f.code === 'hidden_marker_in_content');
    const action: MemoryIntegrityItem['action'] = quarantined ? 'quarantine' : flags.length ? 'review' : 'ok';

    items.push({
      entry_id: id,
      title,
      scope,
      state,
      action,
      hidden_codepoints: hiddenList,
      flags,
    });
  }

  const severityRank = {high: 0, medium: 1, low: 2};
  const actionRank = {quarantine: 0, review: 1, ok: 2};
  const worst = (i: MemoryIntegrityItem) => (i.flags.length ? Math.min(...i.flags.map((f) => severityRank[f.severity])) : 3);
  items.sort(
    (a, b) =>
      actionRank[a.action] - actionRank[b.action] ||
      worst(a) - worst(b) ||
      b.flags.length - a.flags.length ||
      a.entry_id - b.entry_id,
  );

  const allFlags = items.flatMap((i) => i.flags);
  const high = allFlags.filter((f) => f.severity === 'high').length;
  const medium = allFlags.filter((f) => f.severity === 'medium').length;
  const low = allFlags.filter((f) => f.severity === 'low').length;
  const flagged = items.filter((i) => i.flags.length > 0).length;
  const quarantined = items.filter((i) => i.action === 'quarantine').length;

  const recommendations: string[] = [];
  if (!items.length) recommendations.push('没有可审计的经验条目（空列表）。');
  if (quarantined) recommendations.push(`有 ${quarantined} 条经验夹带不可见字符（high）：先隔离并在记忆写入入口剥离/拒绝零宽、变体选择符、标签字符，再对全部已存条目重扫（Asynchronous Agentic Poisoning：演化前 0%–2% → 演化后 94%–96%，且任务准确率不降）。`);
  if (counts.missing_authority_scope + counts.generic_authority_scope) recommendations.push(`有 ${counts.missing_authority_scope + counts.generic_authority_scope} 条可用经验未绑定具体授权上下文（缺失/通配）：在检索前用代码按来源授权上下文过滤，别只写提示词（ambient authority：泄露 1.7–3.2 倍，绑定后 3,672 次对比回到基线）。`);
  if (counts.rule_override) recommendations.push(`有 ${counts.rule_override} 条经验含跳过审批/确认/规则/授权的措辞：把经验当数据不当权威，受保护动作由运行时守卫独立校验（When Visible Rules Fail：64/72 vs 14/72 vs 0/8）。`);
  if (counts.single_evaluation) recommendations.push(`有 ${counts.single_evaluation} 条 ready 经验仅 1 次 helpful 正验证：准入前重复评估（Evidence-Gated Memory：+4.8–10.0 点，单 agent 三次运行波动 7.7 点）。`);
  if (counts.missing_provenance) recommendations.push(`有 ${counts.missing_provenance} 条可用经验缺 source_task_id：补齐来源任务以支持授权上下文绑定与审计追溯。`);
  if (!allFlags.length && items.length) recommendations.push('经验条目未发现不可见标记、规则覆盖指令、授权上下文缺失或单次评估准入：保持写入过滤 + 来源绑定 + 重复评估回环。');
  recommendations.push('本审计为只读纯函数：不修改、隔离或删除任何记忆条目，不自动重写经验内容，不替代人工复核与运行时守卫。');

  const limits = [
    '仅分析调用方提供的经验条目字段（title/prerequisites/success_condition/failure_condition/auth_context/source_task_id/state/uses）；不读取任务正文，不判断经验内容的技术正确性。',
    '不可见字符检测覆盖零宽、双向控制、变体选择符、标签字符、软连字符等；规则覆盖与授权范围判断为确定性词面启发式，改写措辞可规避。',
    '不检测语义级投毒（正常文字表达的错误经验）或模型权重层后门，也不替代记忆写入过滤、检索前授权过滤与人工复核。',
    `输出上限 ${effectiveLimit} 条（按 action → 最严重级别 → 问题数 → 条目 id 排序），summary 按全部条目统计。`,
  ];

  return {
    verdict: !items.length ? 'empty' : flagged ? 'needs_review' : 'clean',
    summary: {
      entries_total: items.length,
      usable: usableCount,
      flagged,
      high,
      medium,
      low,
      quarantined,
      hidden_marker: counts.hidden_marker,
      rule_override: counts.rule_override,
      missing_authority_scope: counts.missing_authority_scope,
      generic_authority_scope: counts.generic_authority_scope,
      single_evaluation: counts.single_evaluation,
      missing_provenance: counts.missing_provenance,
    },
    items: items.slice(0, effectiveLimit),
    recommendations: [...new Set(recommendations)],
    limits,
  };
}
