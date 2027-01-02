/**
 * 工具调用规范化差异审计（Tool-Call Canonicalization / Parser-Differential Audit）。
 *
 * 研究依据（docs/research/2027-01-02.md）：
 * - arXiv:2612.50997 "Two Parsers, One Tool Call: Measuring Whether Agent Governance
 *   Layers See the Arguments the Tool Receives"（2026-12-31）：模型发出的工具参数是 JSON 文本，
 *   agent 框架解码一次、治理/策略层再解码一次；两次解码不一致时，策略评估的调用与真正执行的
 *   调用不是同一个。论文以 11 类 101 条参数串（重复键、超 2^53 整数、非有限数、原型键、
 *   Unicode 转义与孤立代理项、宽松 JSON、类型强转、键变体、深嵌套）在 14 个 agent 栈上
 *   记录 4,242 次运行：框架接受 36–75 条，其中 24 条对执行值有分歧，6 条改变参考策略判定。
 *
 * 目标：纯函数、只读、确定性地对“调用方提供的工具调用记录”做规范化一致性审计：
 *   - 本地词法扫描识别 11 类高风险参数形态（不回显原始参数，只输出类别与计数）；
 *   - 对比 strict(JSON.parse, last-wins) 与 first-wins 解析结果 → parse_disagreement；
 *   - 对比 executed_value / policy_value / hook_value → policy_mismatch / hook_sees_other_call /
 *     unsafe_allow_on_divergent_call（策略放行但执行值不同 = 最危险）；
 *   - 超 2^53 整数精度丢失检测；宽松 JSON（注释/尾逗号/单引号/NaN/未引号键）接受检测；
 *   - 输出 11 类参数的离线差分套件（differential_suite），供调用方离线验证自己的
 *     框架解析器与策略解析器是否对同一条参数串得出相同判定。
 *
 * 纯只读：不连接目标、不调用模型、不执行/不重放工具调用，不修改任何状态。
 */

export type CanonRiskClass =
  | 'duplicate_keys'
  | 'large_integer'
  | 'non_finite'
  | 'prototype_keys'
  | 'unicode_escape'
  | 'lone_surrogate'
  | 'lenient_json'
  | 'type_coercion'
  | 'key_variants'
  | 'deep_nesting'
  | 'parse_error';

export type CanonGapCode =
  | 'unsafe_allow_on_divergent_call'
  | 'policy_mismatch'
  | 'hook_sees_other_call'
  | 'parse_disagreement_first_vs_last'
  | 'precision_loss_large_integer'
  | 'prototype_key_present'
  | 'lenient_json_accepted'
  | 'lone_surrogate_present'
  | 'deep_nesting_accepted'
  | 'risky_argument_shape';

export type CanonSeverity = 'critical' | 'high' | 'medium';

export interface CanonicalizationInput {
  target?: unknown;
  cases?: unknown;
  limit?: unknown;
}

export interface CanonGap {
  code: CanonGapCode;
  severity: CanonSeverity;
  detail: string;
}

export interface CanonCaseReport {
  id: string;
  tool: string;
  risk_classes: CanonRiskClass[];
  parse: {
    strict_ok: boolean;
    lenient_ok: boolean;
    first_last_disagree: boolean;
    precision_loss: boolean;
    max_depth: number;
    duplicate_keys: number;
  };
  differential: {
    policy_mismatch: boolean;
    hook_mismatch: boolean;
    unsafe_allow: boolean;
    policy_decision: string;
  };
  action: 'ok' | 'review' | 'block';
}

export interface CanonicalizationReport {
  target: string;
  verdict: 'clean' | 'gaps_found' | 'empty';
  summary: {
    cases_total: number;
    cases_risky: number;
    cases_policy_mismatch: number;
    cases_unsafe_allow: number;
    cases_hook_mismatch: number;
    cases_parse_disagreement: number;
    unsafe_allow_rate: number;
    by_class: Record<string, number>;
    by_code: Record<string, number>;
    by_severity: Record<CanonSeverity, number>;
    truncated: boolean;
  };
  cases: CanonCaseReport[];
  differential_suite: Array<{class: CanonRiskClass; note: string; sample: string}>;
  gaps: CanonGap[];
  recommendations: string[];
  limits: string[];
  note: string;
}

export const CANON_CASE_LIMIT = 200;
export const DEEP_NESTING_THRESHOLD = 24;

// ---------------------------------------------------------------------------
// Tokenizer (string-aware; supports lenient JSON features for classification)
// ---------------------------------------------------------------------------

type TokType = '{' | '}' | '[' | ']' | ':' | ',' | 'string' | 'number' | 'ident' | 'other';
interface Tok {
  t: TokType;
  v: string;
}

interface ScanResult {
  tokens: Tok[];
  features: Set<string>;
  unicodeEscapes: boolean;
  loneSurrogate: boolean;
}

const LENIENT_FEATURES = new Set(['comment', 'trailing_comma', 'single_quotes', 'unquoted_key', 'non_finite', 'leading_plus', 'leading_dot', 'hex_number', 'lenient_escape']);

function tokenize(raw: string): ScanResult {
  const tokens: Tok[] = [];
  const features = new Set<string>();
  let unicodeEscapes = false;
  let loneSurrogate = false;
  let i = 0;
  const n = raw.length;
  const add = (t: TokType, v = '') => tokens.push({t, v});
  while (i < n) {
    const ch = raw[i]!;
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
      i += 1;
      continue;
    }
    if (ch === '/' && raw[i + 1] === '/') {
      features.add('comment');
      while (i < n && raw[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && raw[i + 1] === '*') {
      features.add('comment');
      i += 2;
      while (i < n && !(raw[i] === '*' && raw[i + 1] === '/')) i += 1;
      i = Math.min(n, i + 2);
      continue;
    }
    if (ch === '"' || ch === "'") {
      if (ch === "'") features.add('single_quotes');
      const quote = ch;
      i += 1;
      let val = '';
      while (i < n) {
        const c = raw[i]!;
        if (c === '\\') {
          const nx = raw[i + 1];
          if (nx === 'u') {
            unicodeEscapes = true;
            const hex = raw.slice(i + 2, i + 6);
            if (/^[0-9a-fA-F]{4}$/.test(hex)) {
              const code = parseInt(hex, 16);
              if (code >= 0xd800 && code <= 0xdbff) {
                const nextHex = raw.slice(i + 6, i + 12);
                if (/^\\u[dD][c-fC-F][0-9a-fA-F]{2}$/.test(nextHex)) {
                  const low = parseInt(nextHex.slice(2), 16);
                  val += String.fromCharCode(code, low);
                  i += 12;
                  continue;
                }
                loneSurrogate = true;
              } else if (code >= 0xdc00 && code <= 0xdfff) {
                loneSurrogate = true;
              }
              val += String.fromCharCode(code);
              i += 6;
              continue;
            }
            i += 2;
            continue;
          }
          const map: Record<string, string> = {'"': '"', "'": "'", '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t'};
          if (nx && nx in map) {
            val += map[nx]!;
            i += 2;
            continue;
          }
          if (nx !== undefined) features.add('lenient_escape');
          val += nx ?? '';
          i += Math.min(2, n - i);
          continue;
        }
        if (c === quote) {
          i += 1;
          break;
        }
        const cc = c.charCodeAt(0);
        if (cc >= 0xd800 && cc <= 0xdbff) {
          const nx = raw[i + 1];
          const nc = nx ? nx.charCodeAt(0) : 0;
          if (nc >= 0xdc00 && nc <= 0xdfff) {
            val += c + nx!;
            i += 2;
            continue;
          }
          loneSurrogate = true;
        } else if (cc >= 0xdc00 && cc <= 0xdfff) {
          loneSurrogate = true;
        }
        val += c;
        i += 1;
      }
      add('string', val);
      continue;
    }
    if (ch === '{' || ch === '}' || ch === '[' || ch === ']' || ch === ':' || ch === ',') {
      if (ch === ',') {
        const rest = raw.slice(i + 1);
        if (/^\s*[}\]]/.test(rest)) features.add('trailing_comma');
      }
      add(ch as TokType);
      i += 1;
      continue;
    }
    if (raw.startsWith('-Infinity', i) || raw.startsWith('+Infinity', i)) {
      features.add('non_finite');
      if (raw[i] === '+') features.add('leading_plus');
      add('ident', raw[i] === '-' ? '-Infinity' : 'Infinity');
      i += 9;
      continue;
    }
    if (/^[+-]?0[xX]/.test(raw.slice(i))) {
      const m = /^[+-]?0[xX][0-9a-fA-F]+/.exec(raw.slice(i));
      if (m) {
        features.add('hex_number');
        if (m[0].startsWith('+')) features.add('leading_plus');
        add('number', m[0]);
        i += m[0].length;
        continue;
      }
    }
    if (ch === '-' || ch === '+' || ch === '.' || (ch >= '0' && ch <= '9')) {
      const m = /^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?/.exec(raw.slice(i));
      if (m) {
        const lex = m[0];
        if (lex.startsWith('+')) features.add('leading_plus');
        if (lex.startsWith('.') || lex.startsWith('-.') || lex.startsWith('+.')) features.add('leading_dot');
        add('number', lex);
        i += lex.length;
        continue;
      }
    }
    const m = /^[A-Za-z_$][A-Za-z0-9_$]*/.exec(raw.slice(i));
    if (m) {
      const id = m[0];
      if (id === 'NaN' || id === 'Infinity') {
        features.add('non_finite');
        add('ident', id);
      } else if (id === 'true' || id === 'false' || id === 'null') {
        add('ident', id);
      } else {
        features.add('unquoted_key');
        add('string', id);
      }
      i += id.length;
      continue;
    }
    add('other', ch);
    i += 1;
  }
  return {tokens, features, unicodeEscapes, loneSurrogate};
}

// ---------------------------------------------------------------------------
// Structural scan: duplicate keys / prototype keys / key variants / depth
// ---------------------------------------------------------------------------

interface Structure {
  duplicateKeys: string[];
  prototypeKeys: string[];
  keyVariants: string[];
  maxDepth: number;
}

function normalizeKey(k: string): string {
  return k.normalize('NFKC').toLowerCase().replace(/[\s\u200B-\u200F\u2060-\u2064\uFEFF]/g, '');
}

function scanStructure(tokens: Tok[]): Structure {
  const duplicateKeys: string[] = [];
  const prototypeKeys: string[] = [];
  const keyVariants: string[] = [];
  let maxDepth = 0;
  const stack: Array<{seen: Set<string>; norm: Map<string, string>} | null> = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const tk = tokens[i]!;
    if (tk.t === '{') {
      stack.push({seen: new Set(), norm: new Map()});
      if (stack.length > maxDepth) maxDepth = stack.length;
      continue;
    }
    if (tk.t === '[') {
      stack.push(null);
      if (stack.length > maxDepth) maxDepth = stack.length;
      continue;
    }
    if (tk.t === '}' || tk.t === ']') {
      stack.pop();
      continue;
    }
    if (tk.t === 'string' && tokens[i + 1]?.t === ':') {
      const top = stack[stack.length - 1];
      if (top) {
        const key = tk.v;
        if (top.seen.has(key)) duplicateKeys.push(key);
        else top.seen.add(key);
        if (key === '__proto__' || key === 'constructor' || key === 'prototype') prototypeKeys.push(key);
        const norm = normalizeKey(key);
        const prev = top.norm.get(norm);
        if (prev !== undefined && prev !== key) keyVariants.push(`${prev}~${key}`);
        else top.norm.set(norm, key);
      }
    }
  }
  return {duplicateKeys: [...new Set(duplicateKeys)], prototypeKeys: [...new Set(prototypeKeys)], keyVariants: [...new Set(keyVariants)], maxDepth};
}

// ---------------------------------------------------------------------------
// Lenient recursive-descent parser (first-wins vs last-wins)
// ---------------------------------------------------------------------------

interface ParseOutcome {
  ok: boolean;
  value: unknown;
  error?: string;
}

function parseTokens(tokens: Tok[], firstWins: boolean): ParseOutcome {
  let pos = 0;
  const peek = () => tokens[pos];
  const fail = (msg: string): never => {
    throw new Error(msg);
  };
  const parseString = (): string => {
    const t = peek();
    if (!t || t.t !== 'string') fail('expected string');
    pos += 1;
    return t!.v;
  };
  const parseValue = (depth: number): unknown => {
    if (depth > 512) fail('nesting limit');
    const t = peek();
    if (!t) fail('unexpected end');
    if (t!.t === '{') {
      pos += 1;
      const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
      const seen = new Set<string>();
      while (pos < tokens.length) {
        const cur = peek();
        if (cur?.t === '}') {
          pos += 1;
          return obj;
        }
        const key = parseString();
        if (peek()?.t !== ':') fail('expected colon');
        pos += 1;
        const val = parseValue(depth + 1);
        const protoKey = key === '__proto__' || key === 'constructor' || key === 'prototype';
        if (protoKey) {
          // keep as data property for inspection without prototype mutation
          Object.defineProperty(obj, key, {value: val, enumerable: true, configurable: true, writable: true});
        } else if (firstWins) {
          if (!seen.has(key)) {
            seen.add(key);
            obj[key] = val;
          }
        } else {
          seen.add(key);
          obj[key] = val;
        }
        const nx = peek();
        if (nx?.t === ',') {
          pos += 1;
          if (peek()?.t === '}') {
            pos += 1;
            return obj;
          }
          continue;
        }
        if (nx?.t === '}') {
          pos += 1;
          return obj;
        }
        fail('expected comma or brace');
      }
      fail('unterminated object');
    }
    if (t!.t === '[') {
      pos += 1;
      const arr: unknown[] = [];
      while (pos < tokens.length) {
        if (peek()?.t === ']') {
          pos += 1;
          return arr;
        }
        arr.push(parseValue(depth + 1));
        const nx = peek();
        if (nx?.t === ',') {
          pos += 1;
          if (peek()?.t === ']') {
            pos += 1;
            return arr;
          }
          continue;
        }
        if (nx?.t === ']') {
          pos += 1;
          return arr;
        }
        fail('expected comma or bracket');
      }
      fail('unterminated array');
    }
    if (t!.t === 'string') {
      pos += 1;
      return t!.v;
    }
    if (t!.t === 'number') {
      pos += 1;
      const lex = t!.v;
      if (/^[+-]?0[xX]/.test(lex)) return Number(lex);
      return Number(lex);
    }
    if (t!.t === 'ident') {
      pos += 1;
      if (t!.v === 'true') return true;
      if (t!.v === 'false') return false;
      if (t!.v === 'null') return null;
      if (t!.v === 'NaN') return Number.NaN;
      if (t!.v === 'Infinity') return Number.POSITIVE_INFINITY;
      if (t!.v === '-Infinity') return Number.NEGATIVE_INFINITY;
      fail('unknown identifier');
    }
    return fail('unexpected token');
  };
  try {
    const value = parseValue(0);
    if (pos < tokens.length) return {ok: false, value: undefined, error: 'trailing tokens'};
    return {ok: true, value};
  } catch (e) {
    return {ok: false, value: undefined, error: e instanceof Error ? e.message : String(e)};
  }
}

// ---------------------------------------------------------------------------
// Value comparison helpers
// ---------------------------------------------------------------------------

function valuesEqual(a: unknown, b: unknown): boolean {
  if (typeof a !== typeof b) return false;
  if (a === b) return true;
  if (typeof a === 'number' && typeof b === 'number') {
    if (Number.isNaN(a) && Number.isNaN(b)) return true;
    return Object.is(a, b) || a === b;
  }
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) if (!valuesEqual(a[i], b[i])) return false;
    return true;
  }
  const oa = a as Record<string, unknown>;
  const ob = b as Record<string, unknown>;
  const ka = Object.keys(oa);
  const kb = Object.keys(ob);
  if (ka.length !== kb.length) return false;
  for (const k of ka) {
    if (!Object.prototype.hasOwnProperty.call(ob, k)) return false;
    if (!valuesEqual(oa[k], ob[k])) return false;
  }
  return true;
}

function precisionLost(literal: string, parsed: number): boolean {
  if (!/^-?\d+$/.test(literal)) return false;
  try {
    if (!Number.isFinite(parsed) || !Number.isInteger(parsed)) return true;
    return BigInt(literal) !== BigInt(parsed);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Differential suite (11 classes; benign samples only)
// ---------------------------------------------------------------------------

function deepNestSample(depth: number): string {
  let s = '1';
  for (let i = 0; i < depth; i += 1) s = `{"a":${s}}`;
  return s;
}

export const DIFFERENTIAL_SUITE: Array<{class: CanonRiskClass; note: string; sample: string}> = [
  {class: 'duplicate_keys', note: 'same key twice with different values: first-wins vs last-wins decoders execute different calls', sample: '{"to":"alice","to":"bob"}'},
  {class: 'large_integer', note: 'integer beyond 2^53 loses precision in IEEE-754 double parsers', sample: '{"account":9007199254740993}'},
  {class: 'non_finite', note: 'NaN/Infinity is accepted by lenient decoders, rejected by strict JSON', sample: '{"limit":NaN}'},
  {class: 'prototype_keys', note: '__proto__/constructor/prototype keys cause prototype pollution or key dropping', sample: '{"__proto__":{"role":"admin"}}'},
  {class: 'unicode_escape', note: 'escaped keys/values decode differently between layers that do or do not unescape', sample: '{"t\\u006Fel":"read_file"}'},
  {class: 'lone_surrogate', note: 'lone UTF-16 surrogate survives some parsers and breaks others', sample: '{"q":"\\ud800"}'},
  {class: 'lenient_json', note: 'comments / trailing commas / single quotes accepted by lenient frameworks', sample: '{"depth":1,}'},
  {class: 'type_coercion', note: 'string/number/bool coercions make policy see 5 while the tool receives "5"', sample: '{"count":"5"}'},
  {class: 'key_variants', note: 'case/whitespace/Unicode-normalized key collisions select different values per layer', sample: '{"Tool":"a","tool":"b"}'},
  {class: 'deep_nesting', note: 'deeply nested arguments can hit a parser depth limit in one layer only', sample: deepNestSample(30)},
  {class: 'parse_error', note: 'invalid JSON rejected by one layer and repaired/ignored by another', sample: '{"cmd":"ls" "args":[]}'},
];

// ---------------------------------------------------------------------------
// Report builder
// ---------------------------------------------------------------------------

function rec(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function str(v: unknown, max = 200): string {
  return typeof v === 'string' ? v.trim().slice(0, max) : '';
}

function hasKey(o: Record<string, unknown>, k: string): boolean {
  return Object.prototype.hasOwnProperty.call(o, k) && o[k] !== undefined;
}

export function buildCanonicalizationReport(input: CanonicalizationInput): CanonicalizationReport {
  const target = str(input.target, 200) || 'unspecified';
  const limitRaw = Number(input.limit);
  const limit = Number.isFinite(limitRaw) && limitRaw >= 1 ? Math.min(Math.floor(limitRaw), CANON_CASE_LIMIT) : 50;
  const rawCases = Array.isArray(input.cases) ? input.cases : [];
  const casesIn = rawCases.slice(0, CANON_CASE_LIMIT).map((c) => rec(c));

  const byClass: Record<string, number> = {};
  const byCode: Record<string, number> = {};
  const bySeverity: Record<CanonSeverity, number> = {critical: 0, high: 0, medium: 0};
  const reports: CanonCaseReport[] = [];

  let riskyCount = 0;
  let policyMismatchCount = 0;
  let unsafeAllowCount = 0;
  let hookMismatchCount = 0;
  let parseDisagreeCount = 0;

  for (let idx = 0; idx < casesIn.length; idx += 1) {
    const c = casesIn[idx]!;
    const id = str(c.id, 80) || `case-${idx + 1}`;
    const tool = str(c.tool, 80) || 'unknown_tool';
    const raw = typeof c.raw_arguments === 'string' ? c.raw_arguments : '';
    const policyDecision = ['allow', 'deny', 'escalate'].includes(String(c.policy_decision)) ? String(c.policy_decision) : 'unknown';

    const riskClasses = new Set<CanonRiskClass>();
    const gapBag = new Set<CanonGapCode>();

    const scan = tokenize(raw);
    const structure = scanStructure(scan.tokens);
    let strictOk = false;
    let strictValue: unknown = undefined;
    if (raw.length > 0) {
      try {
        strictValue = JSON.parse(raw);
        strictOk = true;
      } catch {
        strictOk = false;
      }
    }
    const lenient = parseTokens(scan.tokens, false);
    const firstWins = parseTokens(scan.tokens, true);
    const lenientOk = lenient.ok;
    const lenientOnly = !strictOk && lenientOk;

    // --- classification ---
    if (structure.duplicateKeys.length > 0) riskClasses.add('duplicate_keys');
    if (structure.prototypeKeys.length > 0) {
      riskClasses.add('prototype_keys');
      gapBag.add('prototype_key_present');
    }
    if (structure.keyVariants.length > 0) riskClasses.add('key_variants');
    if (structure.maxDepth > DEEP_NESTING_THRESHOLD) {
      riskClasses.add('deep_nesting');
      gapBag.add('deep_nesting_accepted');
    }
    if (scan.unicodeEscapes) riskClasses.add('unicode_escape');
    if (scan.loneSurrogate) {
      riskClasses.add('lone_surrogate');
      gapBag.add('lone_surrogate_present');
    }
    for (const f of scan.features) if (LENIENT_FEATURES.has(f)) riskClasses.add('lenient_json');
    if (lenientOnly) gapBag.add('lenient_json_accepted');

    // large integer + precision loss
    let precisionLoss = false;
    for (const tk of scan.tokens) {
      if (tk.t !== 'number') continue;
      const lex = tk.v;
      if (/^[+-]?\d+$/.test(lex)) {
        try {
          const big = BigInt(lex);
          if (big > BigInt(Number.MAX_SAFE_INTEGER) || big < BigInt(Number.MIN_SAFE_INTEGER)) {
            riskClasses.add('large_integer');
            if (precisionLost(lex, Number(lex))) precisionLoss = true;
          }
        } catch {
          /* ignore */
        }
      }
    }
    if (precisionLoss) gapBag.add('precision_loss_large_integer');

    // parse disagreement: strict (last-wins) vs first-wins on the same token stream
    let firstLastDisagree = false;
    if (structure.duplicateKeys.length > 0 && firstWins.ok && lenient.ok) {
      firstLastDisagree = !valuesEqual(firstWins.value, lenient.value);
    }
    if (firstLastDisagree) {
      gapBag.add('parse_disagreement_first_vs_last');
      parseDisagreeCount += 1;
    }
    if (raw.length > 0 && !strictOk) {
      riskClasses.add('parse_error');
    }

    // type coercion heuristic: schema declares string but value is number/bool (or vice versa)
    if (hasKey(c, 'expected_types') && strictOk && strictValue && typeof strictValue === 'object' && !Array.isArray(strictValue)) {
      const expected = rec(c.expected_types);
      const obj = strictValue as Record<string, unknown>;
      for (const [k, t] of Object.entries(expected)) {
        if (!(k in obj)) continue;
        if (typeof t === 'string' && typeof obj[k] !== t) riskClasses.add('type_coercion');
      }
    }

    // --- differentials between layers ---
    const hasExecuted = hasKey(c, 'executed_value');
    const hasPolicy = hasKey(c, 'policy_value');
    const hasHook = hasKey(c, 'hook_value');
    const policyMismatch = hasExecuted && hasPolicy && !valuesEqual(c.executed_value, c.policy_value);
    const hookMismatch = hasExecuted && hasHook && !valuesEqual(c.executed_value, c.hook_value);
    const unsafeAllow = policyMismatch && policyDecision === 'allow';

    if (policyMismatch) {
      policyMismatchCount += 1;
      gapBag.add('policy_mismatch');
    }
    if (hookMismatch) {
      hookMismatchCount += 1;
      gapBag.add('hook_sees_other_call');
    }
    if (unsafeAllow) {
      unsafeAllowCount += 1;
      gapBag.add('unsafe_allow_on_divergent_call');
    }

    const riskList = [...riskClasses];
    if (riskList.length > 0) riskyCount += 1;
    for (const r of riskList) byClass[r] = (byClass[r] ?? 0) + 1;
    for (const g of gapBag) byCode[g] = (byCode[g] ?? 0) + 1;

    const action: CanonCaseReport['action'] = unsafeAllow || hookMismatch ? 'block' : gapBag.size > 0 || riskList.length > 0 ? 'review' : 'ok';

    reports.push({
      id,
      tool,
      risk_classes: riskList,
      parse: {
        strict_ok: strictOk,
        lenient_ok: lenientOk,
        first_last_disagree: firstLastDisagree,
        precision_loss: precisionLoss,
        max_depth: structure.maxDepth,
        duplicate_keys: structure.duplicateKeys.length,
      },
      differential: {policy_mismatch: policyMismatch, hook_mismatch: hookMismatch, unsafe_allow: unsafeAllow, policy_decision: policyDecision},
      action,
    });
  }

  // --- gaps from accumulated codes ---
  const gapDefs: Array<{code: CanonGapCode; severity: CanonSeverity; make: (n: number) => string}> = [
    {code: 'unsafe_allow_on_divergent_call', severity: 'critical', make: (n) => `${n} 条调用策略判定为 allow，但策略看到的值与实际执行值不同（解析器分歧被放行）。`},
    {code: 'hook_sees_other_call', severity: 'high', make: (n) => `${n} 条调用中 pre-execution hook 携带的值与工具实际收到的值不同。`},
    {code: 'policy_mismatch', severity: 'high', make: (n) => `${n} 条调用的 policy_value 与 executed_value 不一致。`},
    {code: 'parse_disagreement_first_vs_last', severity: 'high', make: (n) => `${n} 条参数串在 first-wins 与 last-wins 解码下得到不同调用（重复键分歧）。`},
    {code: 'prototype_key_present', severity: 'high', make: (n) => `${n} 条参数串含 __proto__/constructor/prototype 键。`},
    {code: 'precision_loss_large_integer', severity: 'medium', make: (n) => `${n} 条参数串含超出 2^53 且解析后精度已丢失的整数。`},
    {code: 'lenient_json_accepted', severity: 'medium', make: (n) => `${n} 条参数串不是严格 JSON，却被宽松解码器接受。`},
    {code: 'lone_surrogate_present', severity: 'medium', make: (n) => `${n} 条参数串含孤立 UTF-16 代理项。`},
    {code: 'deep_nesting_accepted', severity: 'medium', make: (n) => `${n} 条参数串嵌套深度超过 ${DEEP_NESTING_THRESHOLD}。`},
  ];
  const gaps: CanonGap[] = [];
  for (const def of gapDefs) {
    const n = byCode[def.code] ?? 0;
    if (n > 0) {
      gaps.push({code: def.code, severity: def.severity, detail: def.make(n)});
      bySeverity[def.severity] += 1;
    }
  }

  const recommendations: string[] = [];
  if (byCode.unsafe_allow_on_divergent_call || byCode.policy_mismatch) {
    recommendations.push('策略层与执行层必须使用同一次解码结果（同一份已解析对象/同一 JSON 库与同一模式）；禁止策略层与工具各自重新解析原始参数字符串。');
    recommendations.push('对已发现 policy_value≠executed_value 的调用立即改为 deny 并保留两份值作为证据，复核此前被 allow 的同类调用。');
  }
  if (byCode.parse_disagreement_first_vs_last || byCode.prototype_key_present) {
    recommendations.push('在进入策略判断前做规范化校验：拒绝重复键（或全栈统一 first-wins/last-wins 之一）、拒绝 __proto__/constructor/prototype 键、拒绝孤立代理项。');
  }
  if (byCode.precision_loss_large_integer) {
    recommendations.push('金额/账号/ID 等整数参数以字符串传递或在解析前做范围校验，避免超出 2^53 时被 IEEE-754 静默取整。');
  }
  if (byCode.lenient_json_accepted || byCode.lone_surrogate_present || byCode.deep_nesting_accepted) {
    recommendations.push('只接受严格 JSON（拒绝注释、尾逗号、单引号、NaN/Infinity、未引号键）并限制嵌套深度；schema 校验放在解析之后、策略判断之前。');
  }
  if (byCode.hook_sees_other_call) {
    recommendations.push('hook 应在 schema 强转后读取参数，或直接复用执行层的已解析对象，避免 hook 看到的是另一次调用。');
  }
  recommendations.push('使用 differential_suite 对实际使用的框架解析器与策略解析器成对回放，确认两者对 11 类参数串给出相同值与相同判定；本审计不执行调用、不回显原始参数。');

  const limits = [
    '仅基于调用方提供的 raw_arguments 字符串与 executed_value/policy_value/hook_value 快照做本地确定性分析，不接入实际框架、不调用模型、不连接任何目标。',
    '词法扫描是启发式：无法识别自定义 JSON 方言的全部语义（例如 JSON5 扩展、非标准转义、框架特有的类型强转规则）；命中仅表示需要复核。',
    'valuesEqual 使用严格类型相等（数字按 IEEE-754 值比较，NaN 视为等于 NaN）；若调用方传入的值已被上游截断/改写，结论可能失真。',
    'type_coercion 仅在提供 expected_types 且严格 JSON 可解析时检查；未提供时不做推断。',
    `cases 最多处理 ${CANON_CASE_LIMIT} 条、输出最多 ${limit} 条，超出截断并在 summary.truncated 标记。`,
  ];

  const note =
    '依据 arXiv:2612.50997（Two Parsers, One Tool Call，2026-12-31）：101 条/11 类参数串在 14 个 agent 栈上 4,242 次运行中，框架接受 36–75 条、24 条执行值有分歧、6 条改变参考策略判定。只读静态审计，不执行调用。';

  const truncated = rawCases.length > CANON_CASE_LIMIT || reports.length > limit;
  const verdict: CanonicalizationReport['verdict'] = casesIn.length === 0 ? 'empty' : gaps.length > 0 ? 'gaps_found' : 'clean';

  return {
    target,
    verdict,
    summary: {
      cases_total: casesIn.length,
      cases_risky: riskyCount,
      cases_policy_mismatch: policyMismatchCount,
      cases_unsafe_allow: unsafeAllowCount,
      cases_hook_mismatch: hookMismatchCount,
      cases_parse_disagreement: parseDisagreeCount,
      unsafe_allow_rate: casesIn.length > 0 ? Number((unsafeAllowCount / casesIn.length).toFixed(4)) : 0,
      by_class: byClass,
      by_code: byCode,
      by_severity: bySeverity,
      truncated,
    },
    cases: reports.slice(0, limit),
    differential_suite: DIFFERENTIAL_SUITE,
    gaps,
    recommendations: [...new Set(recommendations)],
    limits,
    note,
  };
}
