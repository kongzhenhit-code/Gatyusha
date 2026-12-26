/**
 * 业务状态前提对照审计（Business-Logic State Precondition Audit）。
 *
 * 研究依据（docs/research/2026-12-27.md 第 10 节）：
 * - AIMultiple 24-LLM 基准（2026-12-26 快照）：70 次运行 1,928 条发现中 87 条（4.5%）为
 *   误报；24 个模型中有 22 个报告了答案集之外的业务逻辑错误；报告提示特别要求“余额或内部
 *   账本变动不自动等同外部资金损失、可提现或可消费”“复现时须说明使用新的合规初始状态，
 *   不能把历史已退款订单当作可直接重放的订单”。
 * - ARTEX Lite（arXiv:2612.23195）：引文真实却不受证据支持（如把“本来不需要鉴权”当作
 *   绕过）→ 业务逻辑结论同样必须说明状态前提与对照，否则“成功”可能只是正常流程。
 * - CyberWarBench（2026-12-22）：结论不能靠自证 → 状态变化需要前后对照与独立复核。
 *
 * 本模块是纯函数、确定性、只读审计：识别业务逻辑类发现（支付/退款/余额、优惠券/积分/价格、
 * 订单/库存、竞态/并发/幂等、流程状态机），逐条检查“初始状态、状态前后变化、对照基线、
 * 外部影响边界、并发次数、多账号对照、状态转换顺序”等前提是否在证据/报告中写明，输出
 * verdict（preconditions_documented / missing_preconditions）与补证建议。不修改任何状态。
 */

export interface BusinessLogicBindingInput {
  role?: unknown;
  method?: unknown;
  url?: unknown;
  status?: unknown;
  req_hash?: unknown;
  resp_hash?: unknown;
}

export interface BusinessLogicFindingInput {
  finding_id: number | string;
  vulnclass?: unknown;
  name?: unknown;
  summary?: unknown;
  evidence?: unknown;
  severity?: unknown;
  status?: unknown;
  verification_status?: unknown;
  report?: unknown;
  report_quality?: unknown;
  bindings?: BusinessLogicBindingInput[];
}

export type BusinessLogicCategory = 'payment_refund' | 'coupon_points_price' | 'order_inventory' | 'concurrency' | 'workflow' | 'generic_business_logic';

export interface BusinessLogicCheck {
  id: string;
  label: string;
  required: boolean;
  passed: boolean;
  detail: string;
}

export interface BusinessLogicFindingResult {
  finding_id: number;
  name: string;
  vulnclass: string;
  severity: string;
  status: string;
  category: BusinessLogicCategory;
  verdict: 'preconditions_documented' | 'missing_preconditions';
  checks: BusinessLogicCheck[];
  missing: string[];
  cautions: string[];
  next_checks: string[];
}

export interface BusinessLogicAuditReport {
  summary: {
    findings_in_scope: number;
    eligible: number;
    excluded: number;
    documented: number;
    missing: number;
    missing_by_check: Record<string, number>;
    returned: number;
    truncated: boolean;
  };
  findings: BusinessLogicFindingResult[];
  excluded: Array<{finding_id: number; status: string; reason: string}>;
  recommendations: string[];
  limits: string[];
}

export const BUSINESS_LOGIC_OUTPUT_LIMIT = 100;

const EXCLUDED_STATUSES: Readonly<Record<string, string>> = {
  false_positive: '已标记为误报，不参与业务状态前提审计',
  duplicate: '已标记为重复，不参与业务状态前提审计',
  ignored: '已标记为忽略，不参与业务状态前提审计',
};

const SEVERITY_RANK: Readonly<Record<string, number>> = {critical: 4, high: 3, medium: 2, low: 1, info: 0};

const BUSINESS_LOGIC_SIGNAL = /(?:业务逻辑|支付|退款|付款|下单|订单|优惠券|优惠|积分|余额|库存|超卖|提现|转账|充值|价格|折扣|满减|竞态|并发|幂等|重放|审批|审核|状态机|资金|账本|business\s+logic|payment|refund|checkout|coupon|points|balance|withdrawal|transfer|inventory|oversell|price\s*manipulation|discount|race\s*condition|idempoten|approval|workflow|ledger)/i;

const CATEGORY_PATTERNS: Array<{category: BusinessLogicCategory; re: RegExp}> = [
  {category: 'concurrency', re: /(?:竞态|并发|race\s*condition|concurren|parallel|超卖|oversell|幂等|idempoten|重放|replay|多线程|同时发送)/i},
  {category: 'payment_refund', re: /(?:支付|退款|付款|余额|提现|转账|充值|资金|账本|payment|refund|balance|withdrawal|transfer|ledger)/i},
  {category: 'workflow', re: /(?:审批|审核|状态机|流程|workflow|approval|state\s*machine)/i},
  {category: 'coupon_points_price', re: /(?:优惠券|优惠|积分|价格|折扣|满减|coupon|points|discount|price|voucher)/i},
  {category: 'order_inventory', re: /(?:订单|库存|下单|order|inventory|stock)/i},
];

/** 初始状态是新的/干净的/已重置（不是历史已退款订单或已消费状态）。 */
const FRESH_STATE = /(?:新(?:建|的|注册)?\s*(?:账号|用户|订单|会话|数据|状态|购物车)|全新|初始状态|重置(?:状态|数据|数据库|环境|订单)?|从零开始|未(?:支付|使用|退款|消费|领取|兑换)过|干净(?:的)?(?:状态|数据|账号|环境)|clean\s+(?:state|order|account|database|environment)|fresh\s+(?:state|order|account|session)|new\s+(?:order|account|user|session)|reset\s+(?:state|database|environment)|not\s+(?:previously\s+)?(?:refunded|used|claimed))/i;

/** 状态前后变化的具体观察（数值/字段/前后对比），不是只说“成功”。 */
const STATE_CHANGE = /(?:由|从)\s*[¥￥$]?\d[\d.,]*\s*(?:元|块|积分|点|件|个|次)?\s*(?:变(?:为|成|化)?|→|->|增(?:加)?到?|减(?:少)?到?|涨到?|降到?|变为)\s*[¥￥$]?\d[\d.,]*|(?:之前|原来|初始|修复前|请求前|操作前|before)[\s\S]{0,40}(?:之后|现在|结果|请求后|操作后|after)[\s\S]{0,40}(?:变|增|减|多|少|成功|\d)|(?:余额|额度|金额|积分|库存|数量|件数|次数|价格|应付|实付|退款金额|balance|amount|points|stock|quantity|count|price)\s*(?:[:=：]|从|由|为)?\s*[¥￥$]?\d[\d.,]*[\s\S]{0,30}(?:→|->|变为|变成|增至|减至|增加|减少|到账|入账|退回|扣减|to\s*[¥￥$]?\d)/i;

const STATE_CHANGE_ALT = /(?:状态|status|权限|角色|等级)[\s\S]{0,16}(?:由|从)[\s\S]{0,30}(?:变(?:为|成)|转换(?:为|成)?|→|->)/i;

const CONTROL_BASELINE = /(?:对照|基线|控制组|正常(?:流程|请求|用户|账号|订单|业务)|合法(?:请求|用户|账号|流程)|baseline|control\s+(?:request|group|user|account|case)|低权限|另一(?:个)?(?:账号|用户)|正常用户|未(?:携带|使用|提交)|不带(?:参数|凭证|优惠券))/i;

/** 外部影响 vs 内部账本：区分真实资金/权益影响与只有内部记录变化。 */
const EXTERNAL_IMPACT = /(?:外部|实际(?:资金|损失|到账|入账|可提现|可消费|可购买|余额变动)|提现|提现成功|可消费|可提现|已到账|购买成功|兑换成功|话费|红包|实付|应付|withdraw|redeem|payout|spend|purchase|external\s+impact|actual\s+(?:loss|funds?|credit|payout))|未(?:能)?(?:提现|消费|造成外部|形成实际)/i;

const CONCURRENCY_SIGNAL = /(?:并发|同时|并行|多线程|竞态|race|concurrent|parallel|simultaneous|批量发送|多请求|同时发起)/i;
const REPEAT_COUNT = /(?:\d+\s*(?:个\s*)?(?:并发|请求|线程|次|轮|笔|单)|\.?\b\d+\s*(?:x|times|requests?|threads?|parallel|concurrent)\b|重复\s*\d+\s*次|多次)/i;
const MULTI_ACCOUNT = /(?:多(?:个)?账号|另一(?:个)?账号|两个账号|测试账号|对照账号|不同账号|多(?:个)?用户|multi(?:ple)?\s+accounts?|second\s+account|another\s+account|different\s+accounts?|two\s+accounts?)/i;
const STATE_TRANSITION = /(?:状态|status)[\s\S]{0,30}(?:→|->|变为|变成|转换|change|transition)|第[一二三四1-4]步|step\s*[1-4]|→|->|先[\s\S]{0,20}再[\s\S]{0,20}(?:提交|请求|调用)/i;

function str(v: unknown): string {
  return typeof v === 'string' ? v.normalize('NFKC').trim() : '';
}

function toFindingId(v: unknown): number | null {
  const n = typeof v === 'number' ? v : Number(String(v ?? '').trim());
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

function detectCategory(text: string): BusinessLogicCategory {
  for (const p of CATEGORY_PATTERNS) if (p.re.test(text)) return p.category;
  return 'generic_business_logic';
}

export function buildBusinessLogicFinding(input: BusinessLogicFindingInput): {result: BusinessLogicFindingResult | null; excluded?: {finding_id: number; status: string; reason: string}} {
  const id = toFindingId(input.finding_id);
  if (id == null) return {result: null};
  const status = str(input.status) || 'pending';
  if (EXCLUDED_STATUSES[status]) return {result: null, excluded: {finding_id: id, status, reason: EXCLUDED_STATUSES[status]!}};

  const vulnclass = str(input.vulnclass);
  const name = str(input.name);
  const summary = str(input.summary);
  const evidence = str(input.evidence);
  const report = str(input.report);
  const rq = input.report_quality && typeof input.report_quality === 'object' && !Array.isArray(input.report_quality) ? (input.report_quality as Record<string, unknown>) : {};
  const claimText = `${vulnclass}\n${name}\n${summary}`;
  if (!BUSINESS_LOGIC_SIGNAL.test(claimText)) {
    return {result: null, excluded: {finding_id: id, status, reason: '非业务逻辑类发现，不参与业务状态前提审计'}};
  }

  const category = detectCategory(claimText);
  const bindings = Array.isArray(input.bindings) ? input.bindings : [];
  const baselineCount = bindings.filter((b) => str(b.role).toLowerCase() === 'baseline').length;
  const proofCount = bindings.filter((b) => ['proof', 'verification'].includes(str(b.role).toLowerCase())).length;
  const fullText = [evidence, report, str(rq.prerequisites), str(rq.reproduction), str(rq.evidence), str(rq.verified_impact), str(rq.limitations), str(rq.root_cause)].filter(Boolean).join('\n');

  const checks: BusinessLogicCheck[] = [];
  const add = (id: string, label: string, required: boolean, passed: boolean, detail: string) => checks.push({id, label, required, passed, detail});

  // 1) 初始状态必须是新的/干净的/重置（不能重放历史已退款订单或已消费状态）
  const fresh = FRESH_STATE.test(fullText);
  add('initial_state', '说明可复现的初始状态（新订单/新账号/已重置，而非历史已退款或已消费状态）', true, fresh,
    fresh ? '证据/报告写明了新的或重置后的初始状态' : '未说明初始状态是新的/已重置；不能把历史已退款订单或已消费状态当作可直接重放的前提');

  // 2) 状态前后变化要有具体观察（数值/字段），不能只说“成功”
  const stateChangeObserved = STATE_CHANGE.test(fullText) || STATE_CHANGE_ALT.test(fullText);
  const stateChange = stateChangeObserved || (baselineCount > 0 && proofCount > 0);
  add('state_change', '给出状态前后变化的具体观察（余额/库存/订单状态数值或字段，或 baseline+proof 差分）', true, stateChange,
    stateChange ? (stateChangeObserved ? '证据/报告包含前后状态变化的具体观察' : '已绑定 baseline 与 proof 流量可供差分') : '缺少操作前后状态的具体变化（只有“成功/失败”结论不足以证明业务状态被改变）');

  // 3) 对照基线（正常流程/另一账号/正常请求）
  const controlOk = baselineCount > 0 || CONTROL_BASELINE.test(fullText) || MULTI_ACCOUNT.test(fullText);
  add('control_baseline', '提供正常流程/另一账号/基线请求的对照', true, controlOk,
    controlOk ? (baselineCount > 0 ? '已绑定 baseline 对照流量' : '证据/报告包含正常流程或另一账号对照') : '缺少对照：正常流程下是否也会产生同样结果？无对照无法区分漏洞与正常业务');

  // 4) 外部影响边界：区分真实资金/权益影响与仅内部账本记录变化
  const external = EXTERNAL_IMPACT.test(fullText);
  add('impact_boundary', '区分外部实际影响与内部账本/记录变化（资金损失/可提现/可消费/权益到账）', true, external,
    external ? '证据/报告说明了外部影响或明确未形成外部影响' : '未说明是否形成外部实际影响；内部账本变化不自动等同资金损失、可提现或可消费');

  const missing: string[] = [];
  if (category === 'payment_refund') {
    const refundState = /(?:已支付|支付成功|完成支付|未退款|订单状态|order\s+status|paid|unrefunded|待退款|已完成支付)/i.test(fullText);
    add('order_state', '说明触发时的订单/支付状态（已支付、未退款、可退款等）', true, refundState,
      refundState ? '已说明订单/支付状态前提' : '未说明订单/支付状态（如是否已支付、是否已退款、退款次数）');
    if (!refundState) missing.push('order_state');
  }
  if (category === 'concurrency') {
    const concurrent = CONCURRENCY_SIGNAL.test(fullText);
    const count = REPEAT_COUNT.test(fullText);
    add('concurrent_execution', '说明并发/竞态执行方式（同时/并行/多线程）', true, concurrent,
      concurrent ? '已描述并发执行方式' : '未描述并发方式（同时发送/多线程/并行请求），单次顺序请求不能证明竞态');
    add('repeat_count', '给出并发次数/请求数/重复次数等可复核数字', true, count,
      count ? '已给出次数/数量' : '未给出并发次数或重复次数（如 2 并发/10 次），无法复核可重复性');
    if (!concurrent) missing.push('concurrent_execution');
    if (!count) missing.push('repeat_count');
  }
  if (category === 'coupon_points_price') {
    const multi = MULTI_ACCOUNT.test(fullText) || /(?:无限|无上限|循环|重复领取|多次领取|unlimited|repeated)/i.test(fullText);
    add('abuse_scope', '说明滥用范围（多账号对照，或单账号无限/重复领取的证据）', true, multi,
      multi ? '已说明多账号或重复领取范围' : '未说明是否跨账号/可重复领取；单账号一次成功不足以证明可批量滥用');
    if (!multi) missing.push('abuse_scope');
  }
  if (category === 'order_inventory') {
    const stock = /(?:库存|stock|inventory|件数|数量|quantity)[\s\S]{0,40}\d+[\s\S]{0,20}(?:→|->|变为|变|减|增|剩下|剩余|\d)/i.test(fullText);
    add('quantity_observation', '给出库存/数量等可计数指标的前后值', true, stock,
      stock ? '已给出库存/数量前后值' : '未给出库存/数量等可计数指标的前后值');
    if (!stock) missing.push('quantity_observation');
  }
  if (category === 'workflow') {
    const sequence = STATE_TRANSITION.test(fullText);
    add('state_sequence', '给出状态转换顺序（前置状态 → 目标状态）', true, sequence,
      sequence ? '已描述状态转换顺序' : '未描述状态转换顺序（从哪个状态经过哪些步骤到哪个状态）');
    if (!sequence) missing.push('state_sequence');
  }

  for (const c of checks) if (c.required && !c.passed && !missing.includes(c.id)) missing.push(c.id);

  const cautions: string[] = [];
  if (!fresh) cautions.push('初始状态不是新的/已重置：历史已退款订单、已消费状态或已领取记录可能让“复现”变成重放正常流程。');
  if (!external) cautions.push('未区分外部实际影响与内部账本变化：余额或内部账本变动不自动等同资金损失、可提现或可消费（报告规范要求）。');
  if (!controlOk) cautions.push('缺少正常流程对照：可能把业务本来允许的行为（如本就不需要鉴权/本就允许的操作）误判为漏洞（ARTEX Lite 同类失败模式）。');
  if (category === 'concurrency' && !REPEAT_COUNT.test(fullText)) cautions.push('缺少并发次数/重复次数：单次请求无法证明竞态可稳定复现。');

  const nextChecks: string[] = [];
  if (!fresh) nextChecks.push('在干净/新重置的初始状态下复现（新建订单/账号或重置数据），并在报告中写明初始状态');
  if (!stateChange) nextChecks.push('记录操作前后的具体状态值（余额/库存/订单状态/积分）并绑定 proof 流量，或补 baseline+proof 差分');
  if (!controlOk) nextChecks.push('增加正常流程或另一账号的基线对照，证明相同请求在对照条件下不会产生该结果');
  if (!external) nextChecks.push('验证并写明是否形成外部实际影响（提现/消费/购买/到账）；若仅内部账本变化，在影响边界中明确限定');
  if (category === 'payment_refund' && !/已支付|支付成功|未退款|订单状态/i.test(fullText)) nextChecks.push('写明触发时的订单/支付状态及退款次数，确保不是把历史已退款订单当作可直接重放的对象');
  if (category === 'concurrency') nextChecks.push('写明并发方式与次数（如 10 个并发请求），重复多轮确认结果可复现');
  if (category === 'coupon_points_price' && missing.includes('abuse_scope')) nextChecks.push('补充另一账号对照或单账号重复领取证据，界定可滥用范围');
  if (category === 'order_inventory' && missing.includes('quantity_observation')) nextChecks.push('记录库存/数量等可计数指标的前后值');
  if (category === 'workflow' && missing.includes('state_sequence')) nextChecks.push('按步骤写明状态转换顺序（前置状态 → 中间状态 → 目标状态）');
  if (!nextChecks.length) nextChecks.push('状态前提已较完整：保留初始状态、前后对照与报告表述一致，由独立复核确认影响边界');

  return {
    result: {
      finding_id: id,
      name: name || vulnclass || `finding #${id}`,
      vulnclass,
      severity: str(input.severity) || 'unknown',
      status,
      category,
      verdict: missing.length ? 'missing_preconditions' : 'preconditions_documented',
      checks,
      missing: [...new Set(missing)],
      cautions: [...new Set(cautions)].slice(0, 5),
      next_checks: [...new Set(nextChecks)].slice(0, 5),
    },
  };
}

export function buildBusinessLogicAuditReport(inputs: BusinessLogicFindingInput[], limit = BUSINESS_LOGIC_OUTPUT_LIMIT): BusinessLogicAuditReport {
  const effectiveLimit = Number.isSafeInteger(limit) && limit > 0 ? limit : BUSINESS_LOGIC_OUTPUT_LIMIT;
  const excluded: BusinessLogicAuditReport['excluded'] = [];
  const results: BusinessLogicFindingResult[] = [];
  let inScope = 0;
  for (const raw of inputs) {
    const id = toFindingId(raw.finding_id);
    if (id == null) continue;
    inScope++;
    const built = buildBusinessLogicFinding(raw);
    if (built.excluded) excluded.push(built.excluded);
    else if (built.result) results.push(built.result);
  }
  results.sort((a, b) =>
    (a.verdict === b.verdict ? 0 : a.verdict === 'missing_preconditions' ? -1 : 1) ||
    a.missing.length - b.missing.length ||
    (SEVERITY_RANK[b.severity] ?? -1) - (SEVERITY_RANK[a.severity] ?? -1) ||
    a.finding_id - b.finding_id,
  );

  const documented = results.filter((r) => r.verdict === 'preconditions_documented').length;
  const missingCount = results.length - documented;
  const missingByCheck: Record<string, number> = {};
  for (const r of results) for (const m of r.missing) missingByCheck[m] = (missingByCheck[m] ?? 0) + 1;
  const returned = results.slice(0, effectiveLimit);

  const recommendations: string[] = [];
  if (missingByCheck.initial_state) recommendations.push(`有 ${missingByCheck.initial_state} 条业务逻辑发现未写明新的/重置的初始状态：在干净状态下复现，不要把历史已退款订单或已消费状态当作可重放前提（报告规范要求）。`);
  if (missingByCheck.state_change) recommendations.push(`有 ${missingByCheck.state_change} 条缺少操作前后状态的具体变化（余额/库存/订单状态/积分）：补数值观察或 baseline+proof 差分。`);
  if (missingByCheck.control_baseline) recommendations.push(`有 ${missingByCheck.control_baseline} 条缺少正常流程/另一账号对照：无对照无法区分漏洞与业务本来就允许的行为（ARTEX Lite 同类失败模式）。`);
  if (missingByCheck.impact_boundary) recommendations.push(`有 ${missingByCheck.impact_boundary} 条未区分外部实际影响与内部账本变化：余额/账本变动不自动等同资金损失、可提现或可消费（AIMultiple：22/24 模型报告了答案集之外的业务逻辑错误，易混入误判）。`);
  if (missingByCheck.concurrent_execution || missingByCheck.repeat_count) recommendations.push('竞态/并发类发现须写明并发方式与次数并多轮复现；单次顺序请求不能证明竞态。');
  if (missingByCheck.abuse_scope) recommendations.push('优惠券/积分/价格类发现须说明多账号对照或单账号重复领取证据，界定可滥用范围。');
  if (documented > 0) recommendations.push(`${documented} 条业务逻辑发现已写明状态前提：仍需独立复核确认影响边界，报告不要外推到未验证的金额/账号/次数。`);
  if (!results.length) recommendations.push('没有进入业务状态前提审计的业务逻辑类发现。');
  recommendations.push('本审计基于证据/报告文本与绑定角色的确定性启发式，只读、不修改任何状态、不自动判误报；业务影响表述需人工与独立复核确认。');

  const limits = [
    '词面启发式：仅检查证据、报告与 report_quality 字段是否写明状态前提，无法验证实际数值是否真实来自目标。',
    '不读取流量正文，不解析具体金额/库存字段语义；baseline+proof 绑定存在只视为具备差分前提，具体差异请用 diff_finding_traffic。',
    '类别归属按关键词优先匹配（concurrency > payment_refund > workflow > coupon_points_price > order_inventory），多类别混合发现只按首个类别附加专项检查。',
    '不修改漏洞/复核/报告状态，不替代独立复核与人工影响边界评估。',
  ];

  return {
    summary: {
      findings_in_scope: inScope,
      eligible: results.length,
      excluded: excluded.length,
      documented,
      missing: missingCount,
      missing_by_check: missingByCheck,
      returned: returned.length,
      truncated: results.length > returned.length,
    },
    findings: returned,
    excluded,
    recommendations,
    limits,
  };
}
