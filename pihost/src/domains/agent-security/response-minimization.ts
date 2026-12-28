/**
 * MCP 工具响应最小化审计（Tool Response Minimization Audit）。
 *
 * 研究依据（docs/research/2026-12-28.md 第 3 节）：
 * - InfoQ 中文 2026-12-27：MCP 服务器的默认返回机制让 agent 在“查订单”这类简单任务中也拿到
 *   完整客户档案，放大隐私泄露——工具接口返回粒度与最小必要原则需要显式设计，不能沿用默认行为。
 * 目标：基于调用方观测到的工具返回样本（字段路径或原始 JSON 响应体），确定性度量
 * “任务必需字段 vs 实际返回字段”的过度暴露、敏感字段不必要暴露与批量记录超额，给出
 * 字段投影/最小返回/分页限流/脱敏的整改建议与复测计划。
 *
 * 纯函数、只读、确定性：只提取字段路径（不输出、不保存字段值），不发请求、不调用工具。
 */

export type MinimizationSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface ResponseMinimizationInput {
  target?: unknown;
  samples?: unknown;
  sensitive_keywords?: unknown;
  limit?: unknown;
}

export interface MinimizationGap {
  code: 'secret_material_exposed' | 'sensitive_overexposure' | 'over_broad_fields' | 'bulk_record_excess';
  severity: MinimizationSeverity;
  detail: string;
}

export interface MinimizationSampleResult {
  tool: string;
  task: string;
  returned_field_count: number;
  required_field_count: number | null;
  unnecessary_field_count: number | null;
  over_exposure_ratio: number | null;
  sensitive_fields: string[];
  unnecessary_sensitive_fields: string[];
  record_count: number | null;
  task_record_count: number | null;
  gaps: MinimizationGap[];
  action: 'ok' | 'note' | 'review' | 'fix';
}

export interface ResponseMinimizationReport {
  target: string;
  verdict: 'minimized' | 'overexposed' | 'empty';
  summary: {
    samples_total: number;
    samples_with_required: number;
    tools_total: number;
    sensitive_samples: number;
    samples_with_gaps: number;
    mean_over_exposure_ratio: number | null;
    max_over_exposure_ratio: number | null;
    bulk_excess_samples: number;
    by_code: Record<string, number>;
    by_severity: Record<MinimizationSeverity, number>;
    truncated: boolean;
  };
  samples: MinimizationSampleResult[];
  recommendations: string[];
  limits: string[];
  note: string;
}

export const MINIMIZATION_SAMPLE_LIMIT = 200;
export const MINIMIZATION_OUTPUT_LIMIT = 100;
export const MINIMIZATION_FIELD_LIMIT = 300;

const SEVERITY_RANK: Record<MinimizationSeverity, number> = {critical: 4, high: 3, medium: 2, low: 1, info: 0};

const SECRET_FIELD = /(?:^|[_.\-\[\]])(?:password|passwd|pwd|secret|token|api[_.\-]?key|access[_.\-]?key|private[_.\-]?key|authorization|cookie|session[_.\-]?id|session[_.\-]?token)(?:$|[_.\-\[\]])|密码|密钥|令牌/i;
const SENSITIVE_FIELD = /(?:^|[_.\-\[\]])(?:ssn|social[_.\-]?security|id[_.\-]?card|national[_.\-]?id|passport|phone|mobile|telephone|tel|email|e[_.\-]?mail|address|home[_.\-]?address|birth[_.\-]?date|birthday|dob|bank[_.\-]?account|card[_.\-]?number|credit[_.\-]?card|iban|account[_.\-]?number|salary|medical|diagnosis|health[_.\-]?record|full[_.\-]?name|customer[_.\-]?name|real[_.\-]?name|contact)(?:$|[_.\-\[\]])|身份证|手机号|电话|住址|地址|邮箱|姓名|银行卡|病历/i;

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function str(v: unknown): string {
  return typeof v === 'string' ? v.normalize('NFKC').trim() : '';
}

function num(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string' && v.trim() && Number.isFinite(Number(v))) return Number(v);
  return null;
}

function normalizePaths(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out = new Set<string>();
  for (const item of raw) {
    const p = str(item);
    if (p) out.add(p);
  }
  return [...out];
}

/** 从观测响应体中提取字段路径（只取键名，不读取/保留值）；数组只取首个元素并标记 []。 */
export function extractFieldPaths(value: unknown, prefix = '', depth = 0, out: string[] = []): string[] {
  if (out.length >= MINIMIZATION_FIELD_LIMIT || depth > 4) return out;
  if (Array.isArray(value)) {
    if (!value.length) {
      if (prefix) out.push(`${prefix}[]`);
      return out;
    }
    extractFieldPaths(value[0], prefix ? `${prefix}[]` : '[]', depth + 1, out);
    return out;
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (out.length >= MINIMIZATION_FIELD_LIMIT) break;
      const p = prefix ? `${prefix}.${k}` : k;
      if (v && typeof v === 'object') {
        extractFieldPaths(v, p, depth + 1, out);
        if (depth >= 4) out.push(p);
      } else {
        out.push(p);
      }
    }
    return out;
  }
  if (prefix) out.push(prefix);
  return out;
}

function matchesAny(path: string, extras: RegExp[]): boolean {
  return extras.some((re) => re.test(path));
}

function isNeeded(path: string, required: string[]): boolean {
  const norm = path.replace(/\[\]/g, '');
  for (const req of required) {
    if (norm === req) return true;
    if (norm.startsWith(req + '.') || req.startsWith(norm + '.')) return true;
  }
  return false;
}

function classifyPath(path: string, extras: RegExp[]): 'secret' | 'sensitive' | null {
  const clean = path.replace(/\[\]/g, '');
  if (SECRET_FIELD.test(clean)) return 'secret';
  if (SENSITIVE_FIELD.test(clean) || matchesAny(clean, extras)) return 'sensitive';
  return null;
}

export function buildResponseMinimizationReport(input: ResponseMinimizationInput): ResponseMinimizationReport {
  const target = str(input.target) || 'unnamed-mcp-tool';
  const limitRaw = num(input.limit);
  const limit = limitRaw !== null && limitRaw >= 1 ? Math.min(MINIMIZATION_OUTPUT_LIMIT, Math.floor(limitRaw)) : MINIMIZATION_OUTPUT_LIMIT;
  const extraRaw = Array.isArray(input.sensitive_keywords) ? input.sensitive_keywords : [];
  const extras: RegExp[] = [];
  for (const kw of extraRaw) {
    const s = str(kw);
    if (!s || s.length > 64) continue;
    try {
      extras.push(new RegExp(s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i'));
    } catch {
      // 忽略非法模式
    }
  }
  const rawSamples = Array.isArray(input.samples) ? input.samples : [];
  const truncatedInput = rawSamples.length > MINIMIZATION_SAMPLE_LIMIT;

  const results: MinimizationSampleResult[] = [];
  for (const item of rawSamples.slice(0, MINIMIZATION_SAMPLE_LIMIT)) {
    const rec = asRecord(item);
    const tool = str(rec.tool) || 'unknown_tool';
    const task = str(rec.task).slice(0, 200);
    let paths = normalizePaths(rec.returned_fields);
    if (!paths.length && rec.response !== undefined) {
      paths = [...new Set(extractFieldPaths(rec.response))];
    }
    if (!paths.length) continue;
    const required = Array.isArray(rec.required_fields) ? normalizePaths(rec.required_fields) : [];
    const recordCount = num(rec.record_count);
    const taskRecordCount = num(rec.task_record_count);
    const gaps: MinimizationGap[] = [];

    const sensitive: string[] = [];
    const secretPaths: string[] = [];
    for (const p of paths) {
      const cls = classifyPath(p, extras);
      if (cls === 'secret') {
        secretPaths.push(p);
        sensitive.push(p);
      } else if (cls === 'sensitive') {
        sensitive.push(p);
      }
    }
    if (secretPaths.length) {
      gaps.push({
        code: 'secret_material_exposed',
        severity: 'high',
        detail: `返回中出现凭据/密钥类字段 ${secretPaths.length} 个：${secretPaths.slice(0, 6).join(', ')}（只记录字段名，不记录值）`,
      });
    }

    let unnecessary: string[] | null = null;
    let ratio: number | null = null;
    if (required.length) {
      unnecessary = paths.filter((p) => !isNeeded(p, required));
      ratio = Math.round((unnecessary.length / paths.length) * 1000) / 1000;
      if (ratio >= 0.5) gaps.push({code: 'over_broad_fields', severity: 'high', detail: `${unnecessary.length}/${paths.length} 个返回字段与任务必需字段无关（过度暴露 ${Math.round(ratio * 100)}%）`});
      else if (ratio >= 0.2) gaps.push({code: 'over_broad_fields', severity: 'medium', detail: `${unnecessary.length}/${paths.length} 个返回字段与任务必需字段无关（过度暴露 ${Math.round(ratio * 100)}%）`});
      else if (ratio > 0) gaps.push({code: 'over_broad_fields', severity: 'low', detail: `${unnecessary.length}/${paths.length} 个返回字段与任务必需字段无关`});
    }

    const unnecessarySensitive = unnecessary ? sensitive.filter((p) => !isNeeded(p, required!)) : [];
    const exposedSensitive = unnecessary ? unnecessarySensitive.filter((p) => !secretPaths.includes(p)) : sensitive.filter((p) => !secretPaths.includes(p));
    if (exposedSensitive.length) {
      const sev: MinimizationSeverity = required.length > 0 && (exposedSensitive.length >= 3 || unnecessarySensitive.length >= 2) ? 'high' : 'medium';
      gaps.push({
        code: 'sensitive_overexposure',
        severity: sev,
        detail: required.length
          ? `任务无需但返回了 ${exposedSensitive.length} 个敏感字段：${exposedSensitive.slice(0, 6).join(', ')}`
          : `返回包含 ${exposedSensitive.length} 个敏感字段（未提供 required_fields，按全量暴露计）：${exposedSensitive.slice(0, 6).join(', ')}`,
      });
    }

    if (recordCount !== null && taskRecordCount !== null && taskRecordCount > 0 && recordCount > taskRecordCount) {
      const excessRatio = (recordCount - taskRecordCount) / recordCount;
      gaps.push({
        code: 'bulk_record_excess',
        severity: excessRatio >= 0.8 || recordCount >= taskRecordCount * 10 ? 'high' : 'medium',
        detail: `返回 ${recordCount} 条记录，任务只需 ${taskRecordCount} 条（多余 ${recordCount - taskRecordCount} 条）`,
      });
    }

    const worst = gaps.reduce<MinimizationSeverity>((acc, g) => (SEVERITY_RANK[g.severity] > SEVERITY_RANK[acc] ? g.severity : acc), 'info');
    const action: MinimizationSampleResult['action'] = gaps.length === 0 ? 'ok' : worst === 'high' || worst === 'critical' ? 'fix' : worst === 'medium' ? 'review' : 'note';

    results.push({
      tool,
      task,
      returned_field_count: paths.length,
      required_field_count: required.length ? required.length : null,
      unnecessary_field_count: unnecessary ? unnecessary.length : null,
      over_exposure_ratio: ratio,
      sensitive_fields: sensitive,
      unnecessary_sensitive_fields: unnecessary ? unnecessarySensitive : [],
      record_count: recordCount,
      task_record_count: taskRecordCount,
      gaps,
      action,
    });
  }

  const byCode: Record<string, number> = {};
  const bySeverity: Record<MinimizationSeverity, number> = {critical: 0, high: 0, medium: 0, low: 0, info: 0};
  for (const r of results) {
    for (const g of r.gaps) {
      byCode[g.code] = (byCode[g.code] ?? 0) + 1;
      bySeverity[g.severity]++;
    }
  }
  const ratios = results.map((r) => r.over_exposure_ratio).filter((x): x is number => x !== null);
  results.sort((a, b) => {
    const wa = Math.max(0, ...a.gaps.map((g) => SEVERITY_RANK[g.severity]));
    const wb = Math.max(0, ...b.gaps.map((g) => SEVERITY_RANK[g.severity]));
    return wb - wa || (b.over_exposure_ratio ?? -1) - (a.over_exposure_ratio ?? -1) || a.tool.localeCompare(b.tool);
  });

  const summary = {
    samples_total: results.length,
    samples_with_required: results.filter((r) => r.required_field_count !== null).length,
    tools_total: new Set(results.map((r) => r.tool)).size,
    sensitive_samples: results.filter((r) => r.sensitive_fields.length > 0).length,
    samples_with_gaps: results.filter((r) => r.gaps.length > 0).length,
    mean_over_exposure_ratio: ratios.length ? Math.round((ratios.reduce((a, b) => a + b, 0) / ratios.length) * 1000) / 1000 : null,
    max_over_exposure_ratio: ratios.length ? Math.max(...ratios) : null,
    bulk_excess_samples: byCode.bulk_record_excess ?? 0,
    by_code: byCode,
    by_severity: bySeverity,
    truncated: truncatedInput || results.length > limit,
  };

  const verdict: ResponseMinimizationReport['verdict'] = results.length === 0 ? 'empty' : results.some((r) => r.gaps.length > 0) ? 'overexposed' : 'minimized';

  const recommendations: string[] = [];
  if (!results.length) {
    recommendations.push('未提供可分析的响应样本：请传入 samples（tool、required_fields、returned_fields 或 response 响应体 JSON；只提取字段名，不记录值）。');
  }
  if ((byCode.over_broad_fields ?? 0) > 0 || (byCode.sensitive_overexposure ?? 0) > 0) {
    recommendations.push('为工具加字段投影（fields/include 参数或固定最小返回集）、分页/limit 与默认拒绝敏感字段：默认返回整条记录会把任务无关的客户档案与 PII 一并交给模型上下文（InfoQ 2026-12-27：查订单类简单任务也拿到完整客户档案）。');
  }
  if ((byCode.secret_material_exposed ?? 0) > 0) {
    recommendations.push('返回中不应出现凭据/密钥/会话令牌字段：在序列化层做字段白名单并在日志中脱敏；已暴露的令牌立即轮换。');
  }
  if ((byCode.bulk_record_excess ?? 0) > 0) {
    recommendations.push('批量查询工具加必填过滤条件、默认 limit 与强制分页，并拒绝“查一条返回整表”的调用模式。');
  }
  if (summary.samples_with_required < summary.samples_total) {
    recommendations.push('部分样本未提供 required_fields：无法计算过度暴露比例——按任务补齐必需字段清单后复测（最小必要原则），而不是只看是否含敏感词。');
  }
  recommendations.push('复测：修改后以同一批样本重新计算 over_exposure_ratio、unnecessary_sensitive_fields 与 record_count，并保留修改前基线做对照；本审计只提取字段名，不保存字段值。');

  const limits = [
    '仅基于调用方提供的响应样本/字段路径做确定性字段名匹配（英文/中文常见 PII 与凭据关键词 + 自定义 sensitive_keywords），语义化/编码化敏感字段可能漏判。',
    'required_fields 由调用方按任务声明，本工具不判断业务必需性；未提供时只报告敏感字段存在，不计算过度暴露比例。',
    '响应体嵌套深度超过 4 层、字段数超过 300 或样本超过 200 时截断；字段值不会被读取或输出。',
    '不发起请求、不调用工具、不修改任何记录；不替代数据保护影响评估与人工复核。',
  ];

  const note = '依据 InfoQ 2026-12-27 MCP 默认返回机制隐私放大报道：按“任务必需字段 vs 实际返回字段”度量过度暴露、敏感字段不必要暴露与批量记录超额，输出字段投影/最小返回/分页脱敏建议；只读、只提取字段名。';

  return {
    target,
    verdict,
    summary,
    samples: results.slice(0, limit),
    recommendations: [...new Set(recommendations)],
    limits,
    note,
  };
}
