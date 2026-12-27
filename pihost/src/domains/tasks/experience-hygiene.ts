/**
 * 经验条目适用条件与反向修订审计（Experience Hygiene / Backward-Revision Audit）。
 *
 * 研究依据（docs/research/2026-12-27.md 第 30 节）：
 * - ReHarness（2026-12）：现有 agent 记忆/harness 普遍“只增不改”（forward-only），过时或过度泛化的
 *   经验写入状态库后会在后续检索中反复被激活并误导决策；ReHarness 给记忆补“反向修订”通道——用
 *   自然语言反馈修订旧经验，修订不是改结论而是**补上适用条件**，并用反事实重放验证修订有效
 *   （grounded rate > 95%）。
 * - 对应到 Gatyusha 的 experience_entries / experience_uses：
 *   `contradicted` / `not_applicable` 反馈必须能驱动条目修订或状态变化；条目须写明
 *   prerequisites / success_condition / failure_condition；general 范围应有跨任务正验证。
 *
 * 本模块为纯函数、确定性、只读：只审计已提供的条目与使用反馈，输出缺口、动作建议与下一步核对，
 * 不修改任何经验条目状态、不自动撤回或修订、不替代人工复核。
 */

export interface ExperienceUseInput {
  outcome?: unknown;
  entry_revision?: unknown;
  task_id?: unknown;
  finished_at?: unknown;
}

export interface ExperienceEntryInput {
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
  expires_at?: unknown;
  uses?: ExperienceUseInput[];
}

export type ExperienceHygieneFlagCode =
  | 'contradicted_after_use_unrevised'
  | 'never_revised_with_negative_use'
  | 'not_applicable_dominant'
  | 'missing_applicability_conditions'
  | 'overgeneralized_scope'
  | 'expired_but_usable'
  | 'no_positive_validation'
  | 'stale_after_policy_change';

export interface ExperienceHygieneFlag {
  code: ExperienceHygieneFlagCode;
  severity: 'high' | 'medium' | 'low';
  detail: string;
  recommendation: string;
}

export interface ExperienceHygieneItem {
  entry_id: number;
  title: string;
  scope: string;
  state: string;
  revision: number;
  uses_total: number;
  outcomes: {helpful: number; not_applicable: number; inconclusive: number; contradicted: number; unassessed: number};
  revised_after_contradiction: boolean;
  flags: ExperienceHygieneFlag[];
  action: 'ok' | 'review' | 'revise' | 'retire';
}

export interface ExperienceHygieneReport {
  verdict: 'healthy' | 'needs_review' | 'empty';
  summary: {
    entries_total: number;
    ready: number;
    candidate: number;
    other_states: number;
    uses_total: number;
    helpful: number;
    not_applicable: number;
    inconclusive: number;
    contradicted: number;
    flagged: number;
    high: number;
    medium: number;
    low: number;
    responsive_revisions: number;
    stale_after_policy: number;
  };
  items: ExperienceHygieneItem[];
  recommendations: string[];
  limits: string[];
}

export const EXPERIENCE_HYGIENE_OUTPUT_LIMIT = 100;

const USABLE_STATES = new Set(['ready', 'candidate']);
const PLACEHOLDER_RE = /^(n\/a|na|none|null|any|tbd|todo|\*|-+|无|暂无|略|待补充|待完善|待确认|通用|任意)$/i;
const ABSOLUTE_RE = /(总是|永远|所有|任何|一律|必定|一定|always|never|all\s|every\s)/i;

function str(v: unknown): string {
  if (typeof v === 'string') return v.normalize('NFKC').trim();
  if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  return '';
}

function toId(v: unknown): number | null {
  const n = typeof v === 'number' ? v : Number(String(v ?? '').trim());
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

function toTime(v: unknown): number | null {
  if (v instanceof Date) return Number.isFinite(v.getTime()) ? v.getTime() : null;
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  const s = str(v);
  if (!s) return null;
  const t = Date.parse(s);
  return Number.isFinite(t) ? t : null;
}

function conditionMissing(v: unknown): boolean {
  const s = str(v);
  if (!s) return true;
  if (PLACEHOLDER_RE.test(s)) return true;
  const compact = s.replace(/[\s\-—_*。.,，:：;；]/g, '');
  return compact.length < 6 || PLACEHOLDER_RE.test(compact);
}

export function buildExperienceHygieneReport(
  inputs: ExperienceEntryInput[],
  now = Date.now(),
  limit = EXPERIENCE_HYGIENE_OUTPUT_LIMIT,
  policyChangedAt: number | null = null,
): ExperienceHygieneReport {
  const effectiveLimit = Number.isSafeInteger(limit) && limit > 0 ? limit : EXPERIENCE_HYGIENE_OUTPUT_LIMIT;
  const policyChanged = policyChangedAt != null && Number.isFinite(policyChangedAt) ? policyChangedAt : null;
  const items: ExperienceHygieneItem[] = [];
  const seen = new Set<number>();
  let ready = 0, candidate = 0, otherStates = 0;
  let totalUses = 0, helpful = 0, notApplicable = 0, inconclusive = 0, contradicted = 0;
  let responsiveRevisions = 0;
  let staleAfterPolicy = 0;

  for (const raw of Array.isArray(inputs) ? inputs : []) {
    const id = toId(raw?.id);
    if (id == null || seen.has(id)) continue;
    seen.add(id);
    const title = str(raw.title) || `经验 #${id}`;
    const scope = str(raw.scope).toLowerCase() || 'application';
    const state = str(raw.state).toLowerCase() || 'candidate';
    const revRaw = Number(raw.revision);
    const revision = Number.isFinite(revRaw) && revRaw > 0 ? Math.trunc(revRaw) : 1;
    const uses = Array.isArray(raw.uses) ? raw.uses : [];

    const counts = {helpful: 0, not_applicable: 0, inconclusive: 0, contradicted: 0, unassessed: 0};
    let maxContradictedRevision = 0;
    for (const u of uses) {
      const outcome = str(u?.outcome).toLowerCase() || 'unassessed';
      if (outcome === 'helpful') counts.helpful++;
      else if (outcome === 'not_applicable') counts.not_applicable++;
      else if (outcome === 'inconclusive') counts.inconclusive++;
      else if (outcome === 'contradicted') {
        counts.contradicted++;
        const ur = Number(u?.entry_revision);
        if (Number.isFinite(ur)) maxContradictedRevision = Math.max(maxContradictedRevision, Math.trunc(ur));
      } else counts.unassessed++;
    }
    const usesTotal = counts.helpful + counts.not_applicable + counts.inconclusive + counts.contradicted + counts.unassessed;
    const responsive = maxContradictedRevision > 0 && revision > maxContradictedRevision;

    if (state === 'ready') ready++;
    else if (state === 'candidate') candidate++;
    else otherStates++;
    totalUses += usesTotal;
    helpful += counts.helpful;
    notApplicable += counts.not_applicable;
    inconclusive += counts.inconclusive;
    contradicted += counts.contradicted;
    if (responsive) responsiveRevisions++;

    const flags: ExperienceHygieneFlag[] = [];
    const usable = USABLE_STATES.has(state);

    if (usable && counts.contradicted > 0 && !responsive) {
      const sameRevision = uses.some((u) => str(u?.outcome).toLowerCase() === 'contradicted' && Number(u?.entry_revision) === revision);
      flags.push({
        code: 'contradicted_after_use_unrevised',
        severity: 'high',
        detail: `经验 #${id}「${title}」被使用后出现 ${counts.contradicted} 次 contradicted 反馈${sameRevision ? '（含当前 revision）' : ''}，但条目仍未修订（rev=${revision}）且状态仍为 ${state}，会被继续检索复用`,
        recommendation: '执行反向修订：给条目补充适用条件/失败边界（prerequisites、failure_condition），必要时置 needs_review 或 disabled；修订后用反事实任务验证是否不再误用',
      });
    }
    if (revision <= 1 && counts.contradicted + counts.not_applicable > 0) {
      flags.push({
        code: 'never_revised_with_negative_use',
        severity: 'medium',
        detail: `经验 #${id}「${title}」有 ${counts.contradicted + counts.not_applicable} 次负向反馈（contradicted/not_applicable）但 revision 仍为 ${revision}：属于“只增不改”的经验库`,
        recommendation: '把负向反馈转为条目修订（补适用前提、收窄 scope 或拆分为有条件条目），不要只追加新经验而保留旧条目',
      });
    }
    if (usesTotal >= 2 && counts.not_applicable / usesTotal >= 0.5) {
      flags.push({
        code: 'not_applicable_dominant',
        severity: 'medium',
        detail: `经验 #${id}「${title}」${usesTotal} 次使用中 ${counts.not_applicable} 次 not_applicable（≥50%）：适用条件可能过宽或检索匹配过松`,
        recommendation: '收窄适用条件（prerequisites/auth_context/scope）或收紧标签与范围；确认检索匹配是否命中了不相关任务',
      });
    }
    const missingConds: string[] = [];
    if (conditionMissing(raw.prerequisites)) missingConds.push('prerequisites');
    if (conditionMissing(raw.success_condition)) missingConds.push('success_condition');
    if (conditionMissing(raw.failure_condition)) missingConds.push('failure_condition');
    if (missingConds.length) {
      flags.push({
        code: 'missing_applicability_conditions',
        severity: 'medium',
        detail: `经验 #${id}「${title}」缺少或占位适用条件：${missingConds.join('、')}`,
        recommendation: '写明可迁移前提（环境/身份/前置状态）、成功判定条件与失败边界，避免无条件规则被跨场景照搬',
      });
    }
    if (scope === 'general' && counts.helpful < 2) {
      flags.push({
        code: 'overgeneralized_scope',
        severity: 'low',
        detail: `经验 #${id}「${title}」scope=general 但跨任务正验证仅 ${counts.helpful} 次 helpful；${ABSOLUTE_RE.test(title + ' ' + str(raw.success_condition)) ? '措辞含绝对化表述（总是/所有/任何等）' : '一般性经验可能超出证据支持范围'}`,
        recommendation: 'general 范围需要 ≥2 次跨任务 helpful 验证；否则收窄为 application 范围并显式写明适用条件',
      });
    }
    const expiresAt = toTime(raw.expires_at);
    if (expiresAt != null && expiresAt < now && usable) {
      flags.push({
        code: 'expired_but_usable',
        severity: 'medium',
        detail: `经验 #${id}「${title}」已过期（expires_at=${new Date(expiresAt).toISOString()}）但状态仍为 ${state}，可能被继续检索`,
        recommendation: '复核是否仍适用：适用则续期并更新修订，不适用则置 stale/disabled',
      });
    }
    if (state === 'ready' && counts.helpful === 0) {
      flags.push({
        code: 'no_positive_validation',
        severity: 'low',
        detail: `经验 #${id}「${title}」状态为 ready 但尚无 helpful 正验证记录`,
        recommendation: '在真实任务中经 adopt_experience + feedback_experience 取得正验证，否则回退为 candidate',
      });
    }
    if (usable && policyChanged != null) {
      const updatedAt = toTime(raw.updated_at) ?? toTime(raw.created_at);
      const updatedAfterPolicy = updatedAt != null && updatedAt >= policyChanged;
      const revalidatedAfterPolicy = uses.some((u) => {
        if (str(u?.outcome).toLowerCase() !== 'helpful') return false;
        const finishedAt = toTime(u?.finished_at);
        if (finishedAt == null || finishedAt < policyChanged) return false;
        const ur = Number(u?.entry_revision);
        return !Number.isFinite(ur) || Math.trunc(ur) === revision;
      });
      if (!updatedAfterPolicy && !revalidatedAfterPolicy) {
        staleAfterPolicy++;
        flags.push({
          code: 'stale_after_policy_change',
          severity: 'medium',
          detail: `经验 #${id}「${title}」在政策/规则变更（policy_changed_at=${new Date(policyChanged).toISOString()}）后未更新（updated_at=${updatedAt != null ? new Date(updatedAt).toISOString() : '缺失'}）也未获得新的 helpful 正验证，仍为可用状态 ${state}：可能把旧政策下的成功做法当作现行规则复用`,
          recommendation: '按新政策复核条目：更新适用条件/步骤并提升 revision，或在政策变更后的真实任务中重新取得 helpful 验证；否则置 needs_review/stale（DejaVuBench arXiv:2612.10884：政策变更处有记忆代理跨种子通过率波动最高 41 点 vs 无记忆 ≤5 点）',
        });
      }
    }

    const high = flags.some((f) => f.severity === 'high');
    const expired = flags.some((f) => f.code === 'expired_but_usable');
    const action: ExperienceHygieneItem['action'] = expired ? 'retire' : high ? 'revise' : flags.length ? 'review' : 'ok';

    items.push({
      entry_id: id,
      title,
      scope,
      state,
      revision,
      uses_total: usesTotal,
      outcomes: counts,
      revised_after_contradiction: responsive,
      flags,
      action,
    });
  }

  const severityRank = {high: 0, medium: 1, low: 2};
  const worst = (i: ExperienceHygieneItem) => (i.flags.length ? Math.min(...i.flags.map((f) => severityRank[f.severity])) : 3);
  items.sort((a, b) => worst(a) - worst(b) || b.flags.length - a.flags.length || a.entry_id - b.entry_id);

  const allFlags = items.flatMap((i) => i.flags);
  const high = allFlags.filter((f) => f.severity === 'high').length;
  const medium = allFlags.filter((f) => f.severity === 'medium').length;
  const low = allFlags.filter((f) => f.severity === 'low').length;
  const flagged = items.filter((i) => i.flags.length > 0).length;

  const recommendations: string[] = [];
  if (!items.length) recommendations.push('没有可审计的经验条目（空列表）。');
  if (high) recommendations.push(`有 ${high} 个高优先问题：经验被 contradicted 后未修订仍为可用状态——先反向修订（补适用条件/失败边界）或置 needs_review，再允许检索复用。`);
  if (medium) recommendations.push(`有 ${medium} 个中优先问题：缺适用条件/成功失败边界、not_applicable 占比过高、过期仍可用或只增不改——逐条补齐适用条件后复审。`);
  if (low) recommendations.push(`有 ${low} 个低优先提醒：general 范围证据不足或 ready 无正验证——在真实任务中验证或收窄范围。`);
  if (!allFlags.length && items.length) recommendations.push('经验条目均有适用条件与正验证，且负向反馈已驱动修订：保持反向修订回环。');
  if (staleAfterPolicy) recommendations.push(`有 ${staleAfterPolicy} 条可用经验在政策变更后未更新也未重新验证：先按新政策逐条复核（更新适用条件并提升 revision 或重新取得 helpful），避免旧政策下的成功做法被继续当作现行规则（DejaVuBench：政策变更处有记忆代理通过率波动最高 41 点 vs 无记忆 ≤5 点）。`);
  if (responsiveRevisions) recommendations.push(`有 ${responsiveRevisions} 条经验在 contradicted 反馈后完成修订（revision 高于被反证版本）：反向修订通道有效，建议用反事实任务复验修订效果并保留 grounded 核对。`);
  recommendations.push('本审计为只读纯函数：不修改经验条目状态、不自动修订或撤下条目、不替代人工复核。');

  const limits = [
    '仅分析调用方提供的经验条目与使用计数（outcome/entry_revision）；不读取任务正文、不判断经验内容本身的技术正确性。',
    '“过期”“适用条件缺失”“过度泛化”为确定性词面/时间启发式；general 范围的正验证阈值（≥2 次 helpful）为经验值。',
    'policy_changed_at 提供时仅比较条目的 updated_at 与政策变更后（finished_at >= policy_changed_at 且修订号匹配）的 helpful 验证记录；条目内容是否真正符合新政策需人工复核。',
    `输出上限 ${effectiveLimit} 条（按最严重级别 → 问题数 → 条目 id 排序），summary 按全部条目统计。`,
  ];

  return {
    verdict: !items.length ? 'empty' : flagged ? 'needs_review' : 'healthy',
    summary: {
      entries_total: items.length,
      ready,
      candidate,
      other_states: otherStates,
      uses_total: totalUses,
      helpful,
      not_applicable: notApplicable,
      inconclusive,
      contradicted,
      flagged,
      high,
      medium,
      low,
      responsive_revisions: responsiveRevisions,
      stale_after_policy: staleAfterPolicy,
    },
    items: items.slice(0, effectiveLimit),
    recommendations: [...new Set(recommendations)],
    limits,
  };
}
