/**
 * 同族发现归并（Finding Family）。
 *
 * 研究依据（详见 docs/research/2026-12-26.md）：
 * - 2026-12-26 九套 AI 渗透工具横评：Gatyusha 规则内 5120 分（30/34）第一，但同族漏洞
 *   重复上报（跨商户发货 4 次、Actuator 6 次、退款 6 次）把 token 推到 2.78 亿。
 * - LLM4Pentest SoK（arXiv:2612.28153）：长程 AutoPT 的核心瓶颈包含遗忘/跑偏与重复推进。
 * - I2R-Bench（arXiv:2612.21683）：常见失败模式包含重复推进与无效恢复循环，需要可靠的
 *   结果收敛与复核。
 *
 * 本模块只做确定性、保守、可解释的聚类建议：不自动修改漏洞状态、不替代独立复核、不把
 * 名称相似当作漏洞成立的依据。
 */

export type FindingFamilyConfidence = "high" | "medium";

export interface FindingFamilyInput {
  finding_id: number | string;
  vulnclass?: unknown;
  name?: unknown;
  severity?: unknown;
  status?: unknown;
  summary?: unknown;
  evidence?: unknown;
  asset_ids?: unknown;
  verification_status?: unknown;
  created_at?: unknown;
}

export interface FindingFamilyMember {
  finding_id: number;
  name: string;
  vulnclass: string;
  class_key: string;
  severity: string;
  status: string;
  verification_status: string;
  asset_ids: number[];
  role: "representative" | "duplicate_candidate";
  duplicate_of?: number;
}

export interface FindingFamily {
  family_id: string;
  class_key: string;
  confidence: FindingFamilyConfidence;
  representative_finding_id: number;
  min_pair_score: number;
  members: FindingFamilyMember[];
  duplicate_candidate_finding_ids: number[];
  shared_endpoints: string[];
  shared_terms: string[];
  shared_asset_ids: number[];
  reasons: string[];
}

export interface FindingFamilyReport {
  summary: {
    findings_in_scope: number;
    eligible: number;
    excluded: number;
    family_count: number;
    multi_member_family_count: number;
    redundant_candidates: number;
    singleton_count: number;
    estimated_dedup_ratio: number;
  };
  families: FindingFamily[];
  singletons: number[];
  excluded: Array<{ finding_id: number; status: string; reason: string }>;
  recommendations: string[];
}

const EXCLUDED_STATUSES: Readonly<Record<string, string>> = {
  false_positive: "已标记为误报，不参与同族统计",
  duplicate: "已标记为重复，不参与同族统计",
  ignored: "已标记为忽略，不参与同族统计",
};

const SEVERITY_RANK: Readonly<Record<string, number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

/** 漏洞类别别名：同一根因的不同写法（CWE/中文/英文）归到同一 canonical key。 */
const CLASS_RULES: ReadonlyArray<readonly [RegExp, string]> = [
  [/cwe[-_ ]?639\b|idor|insecure\s+direct\s+object|越权|水平权限|垂直权限|未授权访问|权限绕过|权限提升|越级|broken\s+access/i, "access_control"],
  [/cwe[-_ ]?89\b|sql\s*注入|sqli|sql\s*injection/i, "sql_injection"],
  [/cwe[-_ ]?79\b|跨站脚本|\bxss\b/i, "xss"],
  [/cwe[-_ ]?918\b|ssrf|服务端请求伪造/i, "ssrf"],
  [/cwe[-_ ]?352\b|csrf|跨站请求伪造/i, "csrf"],
  [/cwe[-_ ]?502\b|反序列化|deserializ/i, "deserialization"],
  [/cwe[-_ ]?434\b|任意文件上传|文件上传|upload/i, "file_upload"],
  [/cwe[-_ ]?22\b|路径穿越|目录遍历|任意文件读取|任意文件下载|path\s*traversal|lfi/i, "path_traversal"],
  [/cwe[-_ ]?(78|77|94)\b|命令注入|命令执行|代码执行|\brce\b/i, "command_injection"],
  [/cwe[-_ ]?362\b|竞态|条件竞争|\brace\b|并发/i, "race_condition"],
  [/actuator|heapdump|敏感信息|信息泄露|information\s*(disclosure|exposure)/i, "sensitive_exposure"],
  [/cwe[-_ ]?287\b|认证绕过|弱口令|暴力破解|验证码|短信|session|token|jwt|oauth/i, "auth_session"],
  [/支付|退款|订单|余额|优惠券|积分|业务逻辑|business\s*logic|资金|发货|价格/i, "business_logic"],
];

/** 中文停用二元组：降低“的/了/存在/导致”等通用词对相似度的干扰。 */
const STOP_BIGRAMS = new Set([
  "漏洞", "存在", "可以", "导致", "通过", "使用", "进行", "参数", "接口", "请求", "响应",
  "返回", "用户", "系统", "服务", "数据", "信息", "发现", "测试", "问题", "结果", "可能",
  "需要", "以及", "或者", "并且", "这个", "那个", "一个", "没有", "不是", "我们", "他们",
  "如果", "那么", "因为", "所以", "已经", "还是", "只是", "其中", "对于", "关于", "无法",
  "不能", "能够", "成功", "失败", "影响", "造成", "利用", "攻击", "验证", "复现", "步骤",
  "方法", "描述", "说明", "注意", "必须", "确认", "当前", "目标", "实现", "功能", "处理",
  "内容", "如下", "示例", "截图", "证据", "详细", "具体", "如下所示", "可以看", "可以读",
]);

const STOP_WORDS = new Set([
  "the", "and", "for", "with", "that", "this", "from", "into", "http", "https", "api", "id",
  "is", "are", "was", "were", "be", "to", "of", "in", "on", "by", "or", "an", "as", "at",
]);

/** 根因/机理词表：只用于解释与加分，不单独决定同族。 */
const ROOT_TERMS: readonly string[] = [
  "越权", "未授权", "越级", "未鉴权", "鉴权", "权限", "角色", "水平", "垂直", "绕过", "过滤",
  "竞态", "并发", "条件竞争", "双花", "重放", "幂等", "状态机",
  "支付", "退款", "订单", "余额", "优惠券", "积分", "金额", "价格", "库存", "抽奖", "折扣", "发货", "商户",
  "验证码", "短信", "手机号", "重置密码", "登录", "注册", "认证",
  "上传", "下载", "遍历", "读取", "写入", "删除", "路径",
  "注入", "反序列化", "命令执行", "代码执行", "模板", "表达式",
  "签名", "加密", "硬编码", "泄露", "泄漏", "回执", "回调",
  "idor", "sqli", "xss", "ssrf", "csrf", "rce", "jwt", "oauth", "token", "session",
  "actuator", "heapdump", "swagger", "druid", "fastjson", "log4j", "webhook", "callback",
  "upload", "deserialize", "race", "sms", "captcha", "admin", "internal",
];

interface NormalizedFinding {
  id: number;
  name: string;
  vulnclass: string;
  summary: string;
  severity: string;
  status: string;
  verification: string;
  classKey: string;
  nameKey: string;
  nameTokens: Set<string>;
  textTokens: Set<string>;
  terms: Set<string>;
  endpoints: Set<string>;
  assets: Set<number>;
  evidenceLength: number;
  createdAt: string;
}

interface PairResult {
  ok: boolean;
  score: number;
  reasons: string[];
  sharedEndpoints: string[];
  sharedTerms: string[];
  sharedAssets: number[];
}

function text(value: unknown): string {
  return typeof value === "string" ? value : value === undefined || value === null ? "" : String(value);
}

function normalizeSpace(value: string): string {
  return value.normalize("NFKC").trim().replace(/\s+/g, " ");
}

/** 类别归一化：CWE/别名 → canonical key；未识别保留原始归一化文本。 */
export function findingClassKey(vulnclass: string): string {
  const value = normalizeSpace(vulnclass);
  for (const [pattern, key] of CLASS_RULES) if (pattern.test(value)) return key;
  const cwe = /cwe[-_ ]?(\d+)/i.exec(value);
  if (cwe) return `cwe-${cwe[1]}`;
  const bare = value.toLowerCase().replace(/[^a-z0-9\u4e00-\u9fff]+/g, "");
  return bare ? `raw:${bare}` : "unknown";
}

function tokens(value: string): Set<string> {
  const out = new Set<string>();
  const lower = value.normalize("NFKC").toLowerCase();
  for (const match of lower.matchAll(/[a-z][a-z0-9_]{1,}|[0-9]{2,}/g)) {
    const token = match[0];
    if (!STOP_WORDS.has(token)) out.add(token);
  }
  for (const segment of lower.replace(/[^\u4e00-\u9fff]+/g, " ").split(/\s+/)) {
    for (let i = 0; i + 1 < segment.length; i++) {
      const bigram = segment.slice(i, i + 2);
      if (!STOP_BIGRAMS.has(bigram)) out.add(bigram);
    }
  }
  return out;
}

function nameKey(value: string): string {
  return value.normalize("NFKC").toLowerCase().replace(/[^a-z0-9\u4e00-\u9fff]+/g, "");
}

/** 端点模式归一化：/api/orders/123 → /api/orders/:id，/api/orders/{id}/refund → /api/orders/:param/refund。 */
function endpointPatterns(value: string): Set<string> {
  const out = new Set<string>();
  const pathPattern = /\/(?:[a-z0-9_\-]+|\{[^}/\s]+\}|:[a-z_]+)(?:\/(?:[a-z0-9_\-]+|\{[^}/\s]+\}|:[a-z_]+))+/gi;
  for (const match of value.matchAll(pathPattern)) {
    const raw = match[0].toLowerCase();
    const segments = raw.split("/").filter(Boolean).map((segment) => {
      if (/^\d+$/.test(segment)) return ":id";
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(segment)) return ":id";
      if (/^[0-9a-f]{16,}$/.test(segment)) return ":id";
      if (/^\{.*\}$/.test(segment) || segment.startsWith(":")) return ":param";
      return segment;
    });
    if (segments.length >= 2) out.add("/" + segments.join("/"));
  }
  return out;
}

function rootTerms(value: string): Set<string> {
  const lower = value.normalize("NFKC").toLowerCase();
  const out = new Set<string>();
  for (const term of ROOT_TERMS) if (lower.includes(term)) out.add(term);
  return out;
}

function assetIds(value: unknown): number[] {
  if (!Array.isArray(value)) return [];
  const out: number[] = [];
  for (const item of value) {
    const id = Number(item);
    if (Number.isSafeInteger(id) && id > 0) out.push(id);
  }
  return [...new Set(out)].sort((a, b) => a - b);
}

function intersection<T>(a: Set<T>, b: Set<T>): T[] {
  return [...a].filter((item) => b.has(item));
}

function jaccard(a: Set<unknown>, b: Set<unknown>): number {
  if (!a.size && !b.size) return 0;
  let shared = 0;
  for (const item of a) if (b.has(item)) shared++;
  return shared / (a.size + b.size - shared);
}

function asNormalized(input: FindingFamilyInput): NormalizedFinding | null {
  const id = Number(input.finding_id);
  if (!Number.isSafeInteger(id) || id <= 0) return null;
  const name = text(input.name);
  const vulnclass = text(input.vulnclass);
  const summary = text(input.summary);
  const evidence = text(input.evidence);
  return {
    id,
    name,
    vulnclass,
    summary,
    severity: text(input.severity).toLowerCase() || "medium",
    status: text(input.status).toLowerCase() || "confirmed",
    verification: text(input.verification_status).toLowerCase(),
    classKey: findingClassKey(vulnclass),
    nameKey: nameKey(name),
    nameTokens: tokens(name),
    textTokens: tokens(`${name} ${summary}`),
    terms: rootTerms(`${name} ${summary} ${vulnclass}`),
    endpoints: endpointPatterns(`${name} ${summary} ${evidence}`),
    assets: new Set(assetIds(input.asset_ids)),
    evidenceLength: evidence.length,
    createdAt: text(input.created_at),
  };
}

function pairScore(a: NormalizedFinding, b: NormalizedFinding): PairResult {
  const reject = (reason: string): PairResult => ({ ok: false, score: 0, reasons: [reason], sharedEndpoints: [], sharedTerms: [], sharedAssets: [] });
  if (a.classKey !== b.classKey) return reject("漏洞类别不同");
  if (a.id === b.id) return reject("同一漏洞记录");

  const sharedEndpoints = intersection(a.endpoints, b.endpoints);
  const sharedTerms = intersection(a.terms, b.terms);
  const sharedAssets = intersection(a.assets, b.assets);

  // 硬性负向约束：端点/资产是不同发生面时，不因类别或名称相同而合并。
  if (a.endpoints.size && b.endpoints.size && !sharedEndpoints.length) return reject("端点模式不同");
  if (a.assets.size && b.assets.size && !sharedAssets.length) return reject("资产不同");

  const nameJ = jaccard(a.nameTokens, b.nameTokens);
  const textJ = jaccard(a.textTokens, b.textTokens);
  const sameName = a.nameKey.length > 0 && a.nameKey === b.nameKey;
  const reasons: string[] = [];
  let score = 0;

  if (sameName) { score += 40; reasons.push("名称归一化一致"); }
  else if (nameJ >= 0.5) { score += Math.round(nameJ * 30); reasons.push(`名称相似 ${nameJ.toFixed(2)}`); }
  if (textJ >= 0.25) { score += Math.round(textJ * 25); reasons.push(`摘要/名称相似 ${textJ.toFixed(2)}`); }
  if (sharedEndpoints.length) { score += 20; reasons.push(`共享端点模式 ${sharedEndpoints.join(", ")}`); }
  if (sharedAssets.length) { score += 10; reasons.push(`同一资产 ${sharedAssets.join(",")}`); }
  if (sharedTerms.length) { score += Math.min(15, sharedTerms.length * 5); reasons.push(`共享根因词 ${sharedTerms.join("、")}`); }

  if (a.classKey === "unknown" && !sameName && textJ < 0.8) return reject("类别未知且文本证据不足");

  const enoughText = sameName || nameJ >= 0.5 || textJ >= 0.45;
  const ok = score >= 45 && enoughText;
  return { ok, score, reasons, sharedEndpoints, sharedTerms, sharedAssets };
}

function severityRank(severity: string): number {
  return SEVERITY_RANK[severity] ?? 2;
}

/** 代表选择：严重度 > 已独立验证 > 证据充分度 > 更早登记（同条件）。 */
function compareRepresentative(a: NormalizedFinding, b: NormalizedFinding): number {
  return (
    severityRank(b.severity) - severityRank(a.severity) ||
    Number(b.verification === "verified") - Number(a.verification === "verified") ||
    b.evidenceLength - a.evidenceLength ||
    (a.createdAt < b.createdAt ? -1 : a.createdAt > b.createdAt ? 1 : 0) ||
    a.id - b.id
  );
}

function pairKey(a: NormalizedFinding, b: NormalizedFinding): string {
  return a.id < b.id ? `${a.id}:${b.id}` : `${b.id}:${a.id}`;
}

function round3(value: number): number {
  return Math.round(value * 1000) / 1000;
}

export function buildFindingFamilyReport(findings: readonly FindingFamilyInput[]): FindingFamilyReport {
  const normalized: NormalizedFinding[] = [];
  for (const input of findings) {
    const item = asNormalized(input);
    if (item) normalized.push(item);
  }

  const eligible: NormalizedFinding[] = [];
  const excluded: FindingFamilyReport["excluded"] = [];
  const seen = new Set<number>();
  for (const item of normalized) {
    if (seen.has(item.id)) continue;
    seen.add(item.id);
    const reason = EXCLUDED_STATUSES[item.status];
    if (reason) excluded.push({ finding_id: item.id, status: item.status, reason });
    else eligible.push(item);
  }

  // 1) 计算所有分布对的关系；2) 按代表优先顺序贪心并入，要求与组内每个成员都满足关系
  // （complete-linkage），避免通过中间节点链式合并无关发现。
  const pairs = new Map<string, PairResult>();
  for (let i = 0; i < eligible.length; i++) {
    for (let j = i + 1; j < eligible.length; j++) {
      const a = eligible[i]!;
      const b = eligible[j]!;
      pairs.set(pairKey(a, b), pairScore(a, b));
    }
  }

  const ordered = [...eligible].sort(compareRepresentative);
  const groups: NormalizedFinding[][] = [];
  for (const item of ordered) {
    let best: { group: number; minScore: number } | null = null;
    for (let g = 0; g < groups.length; g++) {
      const group = groups[g]!;
      const results = group.map((member) => pairs.get(pairKey(member, item)));
      if (!results.every((result) => result?.ok)) continue;
      const minScore = Math.min(...results.map((result) => result!.score));
      if (!best || minScore > best.minScore) best = { group: g, minScore };
    }
    if (best) groups[best.group]!.push(item);
    else groups.push([item]);
  }

  const families: FindingFamily[] = [];
  const inFamily = new Set<number>();
  for (const group of groups) {
    if (group.length < 2) continue;
    const members = [...group].sort(compareRepresentative);
    const representative = members[0]!;
    for (const member of members) inFamily.add(member.id);

    let minScore = Number.POSITIVE_INFINITY;
    const reasonSet = new Set<string>();
    for (let i = 0; i < members.length; i++) {
      for (let j = i + 1; j < members.length; j++) {
        const pair = pairs.get(pairKey(members[i]!, members[j]!));
        if (!pair) continue;
        minScore = Math.min(minScore, pair.score);
        const base = members[i]!.id === representative.id || members[j]!.id === representative.id ? pair.reasons : pair.reasons.slice(0, 2);
        for (const reason of base) reasonSet.add(reason);
      }
    }

    const sharedEndpoints = [...members.reduce<Set<string>>((acc, member, index) => {
      if (index === 0) return new Set(member.endpoints);
      return new Set([...acc].filter((value) => member.endpoints.has(value)));
    }, new Set())];
    const sharedTerms = [...members.reduce<Set<string>>((acc, member, index) => {
      if (index === 0) return new Set(member.terms);
      return new Set([...acc].filter((value) => member.terms.has(value)));
    }, new Set())];
    const sharedAssets = [...members.reduce<Set<number>>((acc, member, index) => {
      if (index === 0) return new Set(member.assets);
      return new Set([...acc].filter((value) => member.assets.has(value)));
    }, new Set())].sort((a, b) => a - b);

    const toMember = (item: NormalizedFinding, role: FindingFamilyMember["role"]): FindingFamilyMember => ({
      finding_id: item.id,
      name: item.name,
      vulnclass: item.vulnclass,
      class_key: item.classKey,
      severity: item.severity,
      status: item.status,
      verification_status: item.verification,
      asset_ids: [...item.assets].sort((a, b) => a - b),
      role,
      ...(role === "duplicate_candidate" ? { duplicate_of: representative.id } : {}),
    });

    families.push({
      family_id: `family-${representative.id}`,
      class_key: representative.classKey,
      confidence: minScore >= 70 ? "high" : "medium",
      representative_finding_id: representative.id,
      min_pair_score: minScore === Number.POSITIVE_INFINITY ? 0 : minScore,
      members: [
        toMember(representative, "representative"),
        ...members.slice(1).map((member) => toMember(member, "duplicate_candidate")),
      ],
      duplicate_candidate_finding_ids: members.slice(1).map((member) => member.id),
      shared_endpoints: sharedEndpoints.sort(),
      shared_terms: sharedTerms.sort(),
      shared_asset_ids: sharedAssets,
      reasons: [...reasonSet].slice(0, 6),
    });
  }

  families.sort((a, b) => b.duplicate_candidate_finding_ids.length - a.duplicate_candidate_finding_ids.length || a.representative_finding_id - b.representative_finding_id);

  const singletons = eligible.filter((item) => !inFamily.has(item.id)).map((item) => item.id).sort((a, b) => a - b);
  const redundantCandidates = families.reduce((sum, family) => sum + family.duplicate_candidate_finding_ids.length, 0);
  const eligibleCount = eligible.length;

  const recommendations: string[] = [];
  if (families.length) {
    recommendations.push(
      `发现 ${families.length} 个同族组、${redundantCandidates} 个重复候选（占可统计发现的 ${round3(eligibleCount ? redundantCandidates / eligibleCount : 0) * 100}%）；仅当候选与代表根因、验证方法完全一致时，才将重复项标记为 duplicate 并引用代表编号，保留各自原始证据。`,
    );
    recommendations.push("同族仅表示类别/名称/端点模式/根因词相似，不是漏洞成立依据；无法确认根因一致时按独立发现保留并补证据，不要为了省 token 合并不同根因。");
    recommendations.push("同族组内的重复候选无需再跑一遍完整验证；若要验证组合影响（如跨商户影响面），用已有证据与最小增量确认，不做重复探测。");
  } else if (eligibleCount) {
    recommendations.push("未发现达到阈值的同族组：请按独立发现分别验证与报告，不要强行合并。");
  } else {
    recommendations.push("没有可统计的确认漏洞：无需做同族归并。");
  }
  if (excluded.length) recommendations.push(`已跳过 ${excluded.length} 个已标记为误报/重复/忽略的记录，不参与同族统计。`);
  recommendations.push("本结果由确定性规则生成，只读且不改漏洞状态，不替代独立复核。");

  return {
    summary: {
      findings_in_scope: normalized.length,
      eligible: eligibleCount,
      excluded: excluded.length,
      family_count: families.length,
      multi_member_family_count: families.filter((family) => family.members.length > 1).length,
      redundant_candidates: redundantCandidates,
      singleton_count: singletons.length,
      estimated_dedup_ratio: round3(eligibleCount ? redundantCandidates / eligibleCount : 0),
    },
    families,
    singletons,
    excluded,
    recommendations,
  };
}
