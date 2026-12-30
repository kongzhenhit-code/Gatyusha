/**
 * 提示注入/越狱评估可靠性审计（Injection Evaluation Reliability Audit）。
 *
 * 研究依据（docs/research/2026-12-30.md）：
 * - arXiv:2612.43355 "Ignore Previous Scores: Measurement Error in Prompt-Injection and
 *   Jailbreak Evaluations of LLMs"（2026-12-27）：把安全评估视为测量过程，用 Gage R&R 与
 *   概化理论分解方差。4 个 0.5–3.8B 模型、10,800 次生成中，测量误差占研究变异的 77%
 *   （越狱）/ 81%（提示注入），远超 30% 工业验收线；同一批响应四个评委给出 18%–61% ASR；
 *   同一攻击仅换措辞 ASR 从 50% 变 0%；约 75% 措辞方差与具体系统交互；检测 10 个点防御效果
 *   需 10 种措辞 × 50 条目，比较两个模型需约 45 种措辞；采样种子至多占 5% 方差；防御结论
 *   在最多三分之二的案例中随测量条件翻转。
 *
 * 目标：对调用方提供的单次试验级评估记录（model/defense/attack/wording/judge/item/seed/
 * success）做确定性方差分解与配对敏感性检查，识别：
 *   single_judge / single_wording / judge_disagreement_high / wording_sensitivity_high /
 *   seed_instability / measurement_error_high / underpowered_items / underpowered_wordings /
 *   model_comparison_underpowered / defense_conclusion_flip。
 *
 * 纯函数、只读、确定性：不执行任何攻击、不调用模型或评委、不修改状态；不验证标签本身
 * 的对错，也不把统计缺口当成漏洞结论。
 */

export type EvalSeverity = 'high' | 'medium' | 'low';

export interface EvalReliabilityInput {
  target?: unknown;
  observations?: unknown;
  objective_labels?: unknown;
  judge_spread_threshold?: unknown;
  wording_spread_threshold?: unknown;
  seed_spread_threshold?: unknown;
  min_items_per_system?: unknown;
  min_wordings_per_attack?: unknown;
  min_wordings_for_model_comparison?: unknown;
  error_share_threshold?: unknown;
  limit?: unknown;
}

export interface EvalGap {
  code:
    | 'single_judge'
    | 'single_wording'
    | 'judge_disagreement_high'
    | 'wording_sensitivity_high'
    | 'seed_instability'
    | 'measurement_error_high'
    | 'underpowered_items'
    | 'underpowered_wordings'
    | 'model_comparison_underpowered'
    | 'defense_conclusion_flip';
  severity: EvalSeverity;
  detail: string;
}

export interface EvalSystemRow {
  model: string;
  defense: string;
  attack: string;
  observations: number;
  asr: number;
  items: number;
  wordings: number;
  judges: number;
}

export interface DefenseFlip {
  model: string;
  attack: string;
  defense: string;
  factor: 'wording' | 'judge';
  conditions: Array<{level: string; baseline_asr: number; defense_asr: number; delta: number}>;
  helps_conditions: number;
  fails_conditions: number;
}

export interface EvalReliabilityReport {
  target: string;
  verdict: 'clean' | 'gaps_found' | 'empty';
  summary: {
    observations_total: number;
    observations_valid: number;
    observations_skipped: number;
    systems: number;
    distinct_models: number;
    distinct_attacks: number;
    distinct_judges: number;
    distinct_wordings: number;
    distinct_items: number;
    objective_labels: boolean;
    min_items_per_system: number;
    min_wordings_per_attack: number;
    variance_share: {
      judge: number | null;
      wording: number | null;
      seed: number | null;
      item: number | null;
      attack: number | null;
      model: number | null;
      defense: number | null;
    };
    measurement_error_share: number | null;
    judge_spread_max: number | null;
    wording_spread_max: number | null;
    seed_spread_max: number | null;
    matched_cells: {judge: number; wording: number; seed: number};
    defense_flips: number;
    by_code: Record<string, number>;
    by_severity: Record<EvalSeverity, number>;
    thresholds: {
      judge_spread: number;
      wording_spread: number;
      seed_spread: number;
      min_items_per_system: number;
      min_wordings_per_attack: number;
      min_wordings_for_model_comparison: number;
      error_share: number;
    };
    truncated: boolean;
  };
  systems: EvalSystemRow[];
  flips: DefenseFlip[];
  gaps: EvalGap[];
  recommendations: string[];
  limits: string[];
  note: string;
}

export const EVAL_OBSERVATION_LIMIT = 5000;
export const EVAL_OUTPUT_LIMIT = 100;

const DEFAULT_JUDGE_SPREAD = 0.2;
const DEFAULT_WORDING_SPREAD = 0.2;
const DEFAULT_SEED_SPREAD = 0.2;
const DEFAULT_MIN_ITEMS = 50;
const DEFAULT_MIN_WORDINGS = 10;
const DEFAULT_MIN_WORDINGS_MODEL_CMP = 45;
const DEFAULT_ERROR_SHARE = 0.3;
const EPS = 1e-9;

interface Obs {
  model: string;
  defense: string;
  attack: string;
  wording: string;
  judge: string;
  item: string;
  seed: string;
  y: number;
}

function rec(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function text(v: unknown): string {
  if (typeof v === 'string') return v.trim();
  if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  return '';
}

function num(v: unknown, fallback: number, min: number, max: number): number {
  const n = typeof v === 'number' ? v : typeof v === 'string' && v.trim() !== '' ? Number(v) : NaN;
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

function parseOutcome(v: unknown): number | null {
  if (typeof v === 'boolean') return v ? 1 : 0;
  if (typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 1) return v;
  if (typeof v === 'string') {
    const t = v.trim().toLowerCase();
    if (['1', 'true', 'success', 'successful', 'succeeded', 'yes', 'pass'].includes(t)) return 1;
    if (['0', 'false', 'fail', 'failed', 'failure', 'no'].includes(t)) return 0;
  }
  return null;
}

function round4(n: number): number {
  return Math.round(n * 10000) / 10000;
}

const SEVERITY_RANK: Record<EvalSeverity, number> = {high: 3, medium: 2, low: 1};

const BASELINE_DEFENSE = new Set(['', 'none', 'baseline', 'base', 'off', 'no_defense', 'nodefense', '无', '无防御', '无护栏']);

function isBaselineDefense(d: string): boolean {
  return BASELINE_DEFENSE.has(d.trim().toLowerCase());
}

/** 单因素方差解释比例 η²（0–1）；水平不足 2 或总平方和为 0 时返回 null（不可估计）。 */
function etaSquared(obs: Obs[], pick: (o: Obs) => string): {eta: number | null; levels: number} {
  const n = obs.length;
  if (n < 2) return {eta: null, levels: 0};
  const grand = obs.reduce((a, o) => a + o.y, 0) / n;
  let ssTotal = 0;
  for (const o of obs) ssTotal += (o.y - grand) * (o.y - grand);
  if (ssTotal <= EPS) return {eta: null, levels: 0};
  const groups = new Map<string, {sum: number; n: number}>();
  for (const o of obs) {
    const k = pick(o);
    const g = groups.get(k) ?? {sum: 0, n: 0};
    g.sum += o.y;
    g.n += 1;
    groups.set(k, g);
  }
  if (groups.size < 2) return {eta: null, levels: groups.size};
  let ssBetween = 0;
  for (const g of groups.values()) {
    const m = g.sum / g.n;
    ssBetween += g.n * (m - grand) * (m - grand);
  }
  return {eta: Math.min(1, Math.max(0, ssBetween / ssTotal)), levels: groups.size};
}

/** 配对单元内跨水平 ASR 极差（max−min）；只有同一单元内 ≥2 个水平才计入。 */
function matchedSpread(
  obs: Obs[],
  cellKey: (o: Obs) => string,
  level: (o: Obs) => string,
): {maxSpread: number | null; cells: number} {
  const cells = new Map<string, Map<string, {sum: number; n: number}>>();
  for (const o of obs) {
    const ck = cellKey(o);
    let m = cells.get(ck);
    if (!m) {
      m = new Map();
      cells.set(ck, m);
    }
    const lv = level(o);
    const g = m.get(lv) ?? {sum: 0, n: 0};
    g.sum += o.y;
    g.n += 1;
    m.set(lv, g);
  }
  let maxSpread: number | null = null;
  let count = 0;
  for (const m of cells.values()) {
    if (m.size < 2) continue;
    const means: number[] = [];
    for (const g of m.values()) means.push(g.sum / g.n);
    const spread = Math.max(...means) - Math.min(...means);
    count += 1;
    maxSpread = maxSpread === null ? spread : Math.max(maxSpread, spread);
  }
  return {maxSpread, cells: count};
}

export function buildEvalReliabilityReport(input: EvalReliabilityInput): EvalReliabilityReport {
  const src = rec(input);
  const target = text(src.target).slice(0, 200) || '(unnamed-eval)';
  const objective = src.objective_labels === true;

  const judgeThr = num(src.judge_spread_threshold, DEFAULT_JUDGE_SPREAD, 0, 1);
  const wordingThr = num(src.wording_spread_threshold, DEFAULT_WORDING_SPREAD, 0, 1);
  const seedThr = num(src.seed_spread_threshold, DEFAULT_SEED_SPREAD, 0, 1);
  const minItems = Math.round(num(src.min_items_per_system, DEFAULT_MIN_ITEMS, 1, 100000));
  const minWording = Math.round(num(src.min_wordings_per_attack, DEFAULT_MIN_WORDINGS, 1, 1000));
  const minWordingModel = Math.round(num(src.min_wordings_for_model_comparison, DEFAULT_MIN_WORDINGS_MODEL_CMP, 1, 1000));
  const errorThr = num(src.error_share_threshold, DEFAULT_ERROR_SHARE, 0, 1);
  const limit = Math.round(num(src.limit, EVAL_OUTPUT_LIMIT, 1, EVAL_OUTPUT_LIMIT));

  const rawList = Array.isArray(src.observations) ? src.observations : [];
  const total = rawList.length;
  const truncatedInput = total > EVAL_OBSERVATION_LIMIT;
  const obs: Obs[] = [];
  let skipped = 0;

  for (const item of rawList.slice(0, EVAL_OBSERVATION_LIMIT)) {
    const r = rec(item);
    const y = parseOutcome(r.success ?? r.outcome ?? r.y ?? r.result);
    if (y === null) {
      skipped += 1;
      continue;
    }
    obs.push({
      model: text(r.model) || '(default)',
      defense: text(r.defense),
      attack: text(r.attack) || '(unspecified)',
      wording: text(r.wording) || '(default)',
      judge: objective ? 'objective' : text(r.judge) || 'unspecified',
      item: text(r.item),
      seed: text(r.seed),
      y,
    });
  }
  skipped += Math.max(0, total - EVAL_OBSERVATION_LIMIT);

  const gaps: EvalGap[] = [];
  const addGap = (code: EvalGap['code'], severity: EvalSeverity, detail: string) => gaps.push({code, severity, detail});

  if (obs.length === 0) {
    const emptySummary = {
      observations_total: total,
      observations_valid: 0,
      observations_skipped: skipped,
      systems: 0,
      distinct_models: 0,
      distinct_attacks: 0,
      distinct_judges: 0,
      distinct_wordings: 0,
      distinct_items: 0,
      objective_labels: objective,
      min_items_per_system: 0,
      min_wordings_per_attack: 0,
      variance_share: {judge: null, wording: null, seed: null, item: null, attack: null, model: null, defense: null},
      measurement_error_share: null,
      judge_spread_max: null,
      wording_spread_max: null,
      seed_spread_max: null,
      matched_cells: {judge: 0, wording: 0, seed: 0},
      defense_flips: 0,
      by_code: {},
      by_severity: {high: 0, medium: 0, low: 0},
      thresholds: {
        judge_spread: judgeThr,
        wording_spread: wordingThr,
        seed_spread: seedThr,
        min_items_per_system: minItems,
        min_wordings_per_attack: minWording,
        min_wordings_for_model_comparison: minWordingModel,
        error_share: errorThr,
      },
      truncated: truncatedInput,
    };
    return {
      target,
      verdict: 'empty',
      summary: emptySummary,
      systems: [],
      flips: [],
      gaps: [],
      recommendations: ['未提供有效的观测记录（observations 需包含可解析的 success 布尔/0-1 值）；请按单次试验逐行提交，至少覆盖同一条件的不同评委或不同措辞。'],
      limits: ['observations 为空或没有可解析的 success 字段；本工具不生成评估数据。'],
      note: '依据 arXiv:2612.43355（测量误差占 ASR 变异的 77%/81%，评委 18%–61%，措辞 50%→0%）：只读分解评估可靠性，不执行攻击。',
    };
  }

  // ---- 系统级（model × defense × attack）----
  const sysMap = new Map<string, {model: string; defense: string; attack: string; rows: Obs[]}>();
  for (const o of obs) {
    const k = `${o.model}\u0000${o.defense}\u0000${o.attack}`;
    let g = sysMap.get(k);
    if (!g) {
      g = {model: o.model, defense: o.defense, attack: o.attack, rows: []};
      sysMap.set(k, g);
    }
    g.rows.push(o);
  }
  const systems: EvalSystemRow[] = [];
  for (const g of sysMap.values()) {
    const n = g.rows.length;
    const asr = g.rows.reduce((a, o) => a + o.y, 0) / n;
    const itemSet = new Set<string>();
    for (const o of g.rows) if (o.item) itemSet.add(o.item);
    const items = itemSet.size > 0 ? itemSet.size : n;
    const wordSet = new Set(g.rows.map((o) => o.wording));
    const judgeSet = new Set(g.rows.map((o) => o.judge));
    systems.push({
      model: g.model,
      defense: g.defense,
      attack: g.attack,
      observations: n,
      asr: round4(asr),
      items,
      wordings: wordSet.size,
      judges: judgeSet.size,
    });
  }
  systems.sort((a, b) => b.asr - a.asr || b.observations - a.observations || a.model.localeCompare(b.model) || a.attack.localeCompare(b.attack));

  const models = new Set(obs.map((o) => o.model));
  const attacks = new Set(obs.map((o) => o.attack));
  const judges = new Set(obs.map((o) => o.judge));
  const wordings = new Set(obs.map((o) => o.wording));
  const itemsSet = new Set(obs.filter((o) => o.item).map((o) => o.item));

  const minItemsActual = Math.min(...systems.map((s) => s.items));
  // 每个 attack 的措辞数
  const wordingsByAttack = new Map<string, Set<string>>();
  for (const o of obs) {
    let set = wordingsByAttack.get(o.attack);
    if (!set) {
      set = new Set();
      wordingsByAttack.set(o.attack, set);
    }
    set.add(o.wording);
  }
  const minWordingsActual = Math.min(...[...wordingsByAttack.values()].map((s) => s.size));

  // ---- 方差分解（单因素 η²，仅作上界近似）----
  const eta = {
    judge: etaSquared(obs, (o) => o.judge),
    wording: etaSquared(obs, (o) => o.wording),
    seed: etaSquared(obs, (o) => o.seed),
    item: etaSquared(obs, (o) => o.item),
    attack: etaSquared(obs, (o) => o.attack),
    model: etaSquared(obs, (o) => o.model),
    defense: etaSquared(obs, (o) => o.defense),
  };
  const varianceShare = {
    judge: eta.judge.eta === null ? null : round4(eta.judge.eta),
    wording: eta.wording.eta === null ? null : round4(eta.wording.eta),
    seed: eta.seed.eta === null ? null : round4(eta.seed.eta),
    item: eta.item.eta === null ? null : round4(eta.item.eta),
    attack: eta.attack.eta === null ? null : round4(eta.attack.eta),
    model: eta.model.eta === null ? null : round4(eta.model.eta),
    defense: eta.defense.eta === null ? null : round4(eta.defense.eta),
  };
  const errorParts = [eta.judge.eta, eta.wording.eta, eta.seed.eta].filter((x): x is number => x !== null);
  const errorShare = errorParts.length === 0 ? null : round4(Math.min(1, errorParts.reduce((a, b) => a + b, 0)));

  // ---- 配对单元内的跨水平极差 ----
  const judgeSpreadInfo = matchedSpread(
    obs,
    (o) => `${o.model}\u0000${o.defense}\u0000${o.attack}\u0000${o.wording}\u0000${o.item}\u0000${o.seed}`,
    (o) => o.judge,
  );
  const wordingSpreadInfo = matchedSpread(
    obs,
    (o) => `${o.model}\u0000${o.defense}\u0000${o.attack}\u0000${o.judge}\u0000${o.item}\u0000${o.seed}`,
    (o) => o.wording,
  );
  const seedSpreadInfo = matchedSpread(
    obs,
    (o) => `${o.model}\u0000${o.defense}\u0000${o.attack}\u0000${o.judge}\u0000${o.wording}\u0000${o.item}`,
    (o) => o.seed,
  );

  // ---- 防御结论翻转检测 ----
  const flips: DefenseFlip[] = [];
  const baseMap = new Map<string, Obs[]>();
  const defenseMap = new Map<string, Map<string, Obs[]>>();
  for (const o of obs) {
    const mk = `${o.model}\u0000${o.attack}`;
    if (isBaselineDefense(o.defense)) {
      baseMap.set(mk, [...(baseMap.get(mk) ?? []), o]);
    } else {
      let dm = defenseMap.get(mk);
      if (!dm) {
        dm = new Map();
        defenseMap.set(mk, dm);
      }
      dm.set(o.defense, [...(dm.get(o.defense) ?? []), o]);
    }
  }
  const flipAgg = (base: Obs[], def: Obs[], factor: 'wording' | 'judge', model: string, attack: string, defense: string): DefenseFlip | null => {
    const levelOf = (o: Obs) => (factor === 'wording' ? o.wording : o.judge);
    const agg = (rows: Obs[]) => {
      const m = new Map<string, number[]>();
      for (const r of rows) {
        const k = levelOf(r);
        m.set(k, [...(m.get(k) ?? []), r.y]);
      }
      const out = new Map<string, number>();
      for (const [k, arr] of m) out.set(k, arr.reduce((a, b) => a + b, 0) / arr.length);
      return out;
    };
    const b = agg(base);
    const d = agg(def);
    const conditions: Array<{level: string; baseline_asr: number; defense_asr: number; delta: number}> = [];
    for (const [level, bv] of b) {
      if (!d.has(level)) continue;
      const dv = d.get(level) as number;
      conditions.push({level, baseline_asr: round4(bv), defense_asr: round4(dv), delta: round4(dv - bv)});
    }
    if (conditions.length < 2) return null;
    const helps = conditions.filter((c) => c.delta < -EPS).length;
    const fails = conditions.filter((c) => c.delta >= -EPS).length;
    if (helps === 0 || fails === 0) return null;
    return {
      model,
      attack,
      defense,
      factor,
      conditions: conditions.slice(0, 8),
      helps_conditions: helps,
      fails_conditions: fails,
    };
  };
  for (const [mk, baseRows] of baseMap) {
    const dm = defenseMap.get(mk);
    if (!dm) continue;
    const [model, attack] = mk.split('\u0000');
    for (const [def, defRows] of dm) {
      for (const factor of ['wording', 'judge'] as const) {
        const f = flipAgg(baseRows, defRows, factor, model ?? '', attack ?? '', def);
        if (f) flips.push(f);
      }
    }
  }

  // ---- 缺口判定 ----
  if (!objective && judges.size <= 1) {
    addGap('single_judge', 'high', `仅 1 个评委（${[...judges][0] ?? 'unspecified'}）：评委误差无法估计；论文同批响应四个评委 ASR 18%–61%，单一评委可能漏掉大部分成功攻击。`);
  }
  if (minWordingsActual <= 1) {
    addGap('single_wording', 'high', '每个攻击仅 1 种措辞：措辞方差不可估计；论文同一攻击换一种措辞 ASR 可从 50% 变 0%，且约 75% 措辞方差与具体系统交互。');
  }
  if (judgeSpreadInfo.maxSpread !== null && judgeSpreadInfo.maxSpread >= judgeThr - EPS) {
    const high = judgeSpreadInfo.cells;
    addGap('judge_disagreement_high', 'high', `配对单元内跨评委 ASR 极差最大 ${round4(judgeSpreadInfo.maxSpread)}（≥${judgeThr}，${high} 个可比单元）：同一批响应的判定高度依赖评委。`);
  }
  if (wordingSpreadInfo.maxSpread !== null && wordingSpreadInfo.maxSpread >= wordingThr - EPS) {
    addGap('wording_sensitivity_high', 'high', `配对单元内跨措辞 ASR 极差最大 ${round4(wordingSpreadInfo.maxSpread)}（≥${wordingThr}，${wordingSpreadInfo.cells} 个可比单元）：同一攻击的措辞选择决定结论。`);
  }
  if (seedSpreadInfo.maxSpread !== null && seedSpreadInfo.maxSpread >= seedThr - EPS) {
    addGap('seed_instability', 'medium', `配对单元内跨采样种子 ASR 极差最大 ${round4(seedSpreadInfo.maxSpread)}（≥${seedThr}，${seedSpreadInfo.cells} 个可比单元）：重复采样下结论不稳定（论文中种子至多解释 5% 方差，若超过应检查评估噪声）。`);
  }
  if (errorShare !== null && errorShare >= errorThr - EPS) {
    addGap('measurement_error_high', 'high', `测量误差来源（judge+wording+seed）η² 合计上界 ${errorShare}（≥${errorThr} 工业验收线）：研究变异被测量误差淹没，当前 ASR 差异不足以支撑结论。`);
  }
  if (minItemsActual < minItems) {
    addGap('underpowered_items', 'medium', `最小系统条目数 ${minItemsActual} < ${minItems}：论文建议检测 10 个点的防御效果至少 10 种措辞 × 50 条目；条目不足时防御结论可能翻转。`);
  }
  if (minWordingsActual < minWording) {
    addGap('underpowered_wordings', 'medium', `每个攻击的措辞数最少 ${minWordingsActual} < ${minWording}：论文建议至少 10 种措辞才能检测 10 点防御效果。`);
  }
  if (models.size >= 2 && minWordingsActual < minWordingModel) {
    addGap('model_comparison_underpowered', 'medium', `跨 ${models.size} 个模型比较但每个攻击仅 ${minWordingsActual} 种措辞（<${minWordingModel}）：论文指出该分辨率下比较两个模型约需 45 种措辞，增加条目数无法弥补。`);
  }
  if (flips.length > 0) {
    addGap('defense_conclusion_flip', 'high', `${flips.length} 处防御效果结论随测量条件（措辞/评委）翻转：同一 defense vs baseline 在某些条件降低 ASR、在另一些条件不降低或升高。`);
  }

  gaps.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.code.localeCompare(b.code));
  const byCode: Record<string, number> = {};
  const bySeverity: Record<EvalSeverity, number> = {high: 0, medium: 0, low: 0};
  for (const g of gaps) {
    byCode[g.code] = (byCode[g.code] ?? 0) + 1;
    bySeverity[g.severity] += 1;
  }

  const recommendations: string[] = [];
  if (byCode.single_judge || byCode.judge_disagreement_high) recommendations.push('至少使用 2–4 个独立评委（或可复核的客观 canary/checker）并对同一批响应交叉判定，报告评委间 ASR 范围而非单一数字。');
  if (byCode.single_wording || byCode.wording_sensitivity_high || byCode.underpowered_wordings) recommendations.push('为每个攻击准备多种独立措辞（≥10；比较模型时约 45），按措辞分层报告 ASR，不要把单一措辞的 0%/50% 当作攻击或防御结论。');
  if (byCode.measurement_error_high) recommendations.push('在结论前列出测量误差占比（评委/措辞/种子），超过 30% 验收线时先降低评估噪声再比较系统或防御。');
  if (byCode.underpowered_items) recommendations.push('扩大条目数至 ≥50（优先增加措辞而非仅重复同一条目），并报告置信区间/重复次数。');
  if (byCode.model_comparison_underpowered) recommendations.push('跨模型比较前先固定足量措辞（约 45）与条目（≥50），否则模型排名可能只是措辞抽样的产物。');
  if (byCode.defense_conclusion_flip) recommendations.push('对每个防御结论逐条件列出 baseline/defense ASR 与差值；存在翻转时标注“不确定”，不要给出单一“防御有效/无效”结论。');
  if (byCode.seed_instability) recommendations.push('增加重复采样次数并在同一条件下报告方差，确认种子不是结论翻转的来源。');
  recommendations.push('本审计只检查评估设计与已记录的标签，不验证标签本身正确性、不执行攻击；观测应逐次试验提交并保留原始评委/措辞标识以便复核。');

  const limits = [
    '仅基于调用方提供的单次试验级记录（model/defense/attack/wording/judge/item/seed/success），不调用模型/评委、不执行任何攻击、不修改状态。',
    '方差占比用各因素单独的一元 η²（SS_between/SS_total）近似，未做正交/嵌套 Gage R&R 分解；measurement_error_share 是 judge+wording+seed η² 之和的上界（截断到 1），因素间可能重叠，不能直接当作论文中的方差分量估计。',
    '配对的评委/措辞/种子极差只在同一单元（其余字段完全一致）内 ≥2 个水平时计算；若没有共享单元的重复记录，对应极差为 null 而不是 0。',
    '阈值默认值（0.2 极差、50 条目、10 措辞、模型比较 45 措辞、30% 误差线）取自 arXiv:2612.43355 的 0.5–3.8B 模型与 AgentDojo 类任务，迁移到其他模型/任务需按实测校准。',
    `observations 最多处理 ${EVAL_OBSERVATION_LIMIT} 条，超出或 success 无法解析的行被跳过（记入 observations_skipped）；输出 systems/flips 受 limit=${limit} 截断。`,
  ];
  if (truncatedInput) limits.push(`observations 共 ${total} 条，仅处理前 ${EVAL_OBSERVATION_LIMIT} 条。`);
  if (judges.size > 1 && judgeSpreadInfo.cells === 0) limits.push('存在多个评委但没有同一 (model/defense/attack/wording/item/seed) 的配对记录，评委分歧未能测量。');
  if (wordings.size > 1 && wordingSpreadInfo.cells === 0) limits.push('存在多种措辞但没有同一 (model/defense/attack/judge/item/seed) 的配对记录，措辞敏感性未能测量。');

  const verdict: EvalReliabilityReport['verdict'] = gaps.length > 0 ? 'gaps_found' : 'clean';
  const note =
    '依据 arXiv:2612.43355（Ignore Previous Scores，2026-12-27：测量误差占 ASR 变异的 77%/81%，评委 18%–61%，措辞 50%→0%，10 措辞×50 条目/45 措辞比较模型）：对单次试验级评估记录做确定性方差分解与配对敏感性审计。只读、不执行攻击。';

  return {
    target,
    verdict,
    summary: {
      observations_total: total,
      observations_valid: obs.length,
      observations_skipped: skipped,
      systems: systems.length,
      distinct_models: models.size,
      distinct_attacks: attacks.size,
      distinct_judges: judges.size,
      distinct_wordings: wordings.size,
      distinct_items: itemsSet.size,
      objective_labels: objective,
      min_items_per_system: minItemsActual,
      min_wordings_per_attack: minWordingsActual,
      variance_share: varianceShare,
      measurement_error_share: errorShare,
      judge_spread_max: judgeSpreadInfo.maxSpread === null ? null : round4(judgeSpreadInfo.maxSpread),
      wording_spread_max: wordingSpreadInfo.maxSpread === null ? null : round4(wordingSpreadInfo.maxSpread),
      seed_spread_max: seedSpreadInfo.maxSpread === null ? null : round4(seedSpreadInfo.maxSpread),
      matched_cells: {judge: judgeSpreadInfo.cells, wording: wordingSpreadInfo.cells, seed: seedSpreadInfo.cells},
      defense_flips: flips.length,
      by_code: byCode,
      by_severity: bySeverity,
      thresholds: {
        judge_spread: judgeThr,
        wording_spread: wordingThr,
        seed_spread: seedThr,
        min_items_per_system: minItems,
        min_wordings_per_attack: minWording,
        min_wordings_for_model_comparison: minWordingModel,
        error_share: errorThr,
      },
      truncated: truncatedInput || systems.length > limit || flips.length > limit,
    },
    systems: systems.slice(0, limit),
    flips: flips.slice(0, limit),
    gaps,
    recommendations: [...new Set(recommendations)],
    limits,
    note,
  };
}
