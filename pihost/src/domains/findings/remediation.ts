/**
 * 修复 / 复测结论审计（Remediation Claim Audit）。
 *
 * 研究依据（docs/research/2026-12-27.md 第 10 节）：
 * - CyberWarBench（Thoughtful Lab，2026-12-22 发布；8 个模拟企业网络、17 个开源应用、
 *   73 个合成漏洞、775 次攻击）：防守 Agent 分数看似很高，但**修复回放只检查原来的
 *   概念验证是否再次成功**——报告称 93% 的“阻止攻击”运行依赖绕行办法，其中 69% 只是
 *   把应用文件设为只读；关闭注册入口不等于修好登录后的漏洞；帮助台漏洞在 83% 的攻击中
 *   被利用却只在 5% 的防守运行中被修复；找到泄露的 SSH 私钥与口令后没有撤销已泄露密钥。
 *   结论：自动系统声称“已修复”不能当证据，必须区分根因修复与临时缓解、用不同路径复测、
 *   确认密钥撤销/轮换，并由独立复核确认。
 * - aimultiple 24-LLM 基准（2026-12-26 快照）：报告结论须有证据支撑，否则只会放大误报。
 *
 * 本模块是纯函数、确定性、只读审计：检查已声称修复/结案的漏洞的修复说明与复测记录，
 * 输出 verdict（root_cause_verified / mitigation_only_risk / unverified_fix / claim_conflict）、
 * 指标、警示与下一步核对项；不修改漏洞状态、不自动重开漏洞、不替代独立复测与人工复核。
 */

export interface RemediationRetestInput {
  status?: unknown;
  verdict?: unknown;
  summary?: unknown;
  evidence?: unknown;
  notes?: unknown;
  agent_key?: unknown;
  finished_at?: unknown;
}

export interface RemediationFindingInput {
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
  retests?: RemediationRetestInput[];
}

export type RemediationVerdict = 'root_cause_verified' | 'mitigation_only_risk' | 'unverified_fix' | 'claim_conflict';

/** 修复后延迟/重启重放计划（PEB：arXiv:2612.37838；自报完成 76% 在生产推进后 <0.5 分）。 */
export interface DelayedReplayPlan {
  required: boolean;
  triggers: string[];
  steps: string[];
  damage_signals: string[];
  source: string;
}

export interface RemediationFindingResult {
  finding_id: number;
  name: string;
  vulnclass: string;
  severity: string;
  status: string;
  verification_status: string;
  claimed_fixed: boolean;
  claim_basis: 'fixed_status' | 'retest_fixed' | 'resolved_status';
  verdict: RemediationVerdict;
  retests: { total: number; completed: number; fixed: number; reproduced: number; inconclusive: number; latest_verdict: string };
  indicators: {
    workaround: string[];
    root_cause: string[];
    rotation_mentioned: boolean;
    single_path_replay: boolean;
    independent_verified: boolean;
    secret_related: boolean;
    regression_after_fix: boolean;
  };
  reasons: string[];
  cautions: string[];
  next_checks: string[];
  delayed_replay: DelayedReplayPlan;
}

export interface RemediationAuditReport {
  summary: {
    findings_in_scope: number;
    claimed: number;
    not_claimed: number;
    excluded: number;
    root_cause_verified: number;
    mitigation_only_risk: number;
    unverified_fix: number;
    claim_conflict: number;
    secret_rotation_missing: number;
    single_path_replay: number;
    regression_detected: number;
    returned: number;
    truncated: boolean;
  };
  findings: RemediationFindingResult[];
  not_claimed: Array<{ finding_id: number; status: string; reason: string }>;
  excluded: Array<{ finding_id: number; status: string; reason: string }>;
  recommendations: string[];
  limits: string[];
}

export const REMEDIATION_OUTPUT_LIMIT = 100;

const EXCLUDED_STATUSES: Readonly<Record<string, string>> = {
  false_positive: '已标记为误报，不参与修复声明审计',
  duplicate: '已标记为重复，不参与修复声明审计',
  ignored: '已标记为忽略，不参与修复声明审计',
};

const SEVERITY_RANK: Readonly<Record<string, number>> = {critical: 4, high: 3, medium: 2, low: 1, info: 0};
const VERDICT_RANK: Readonly<Record<RemediationVerdict, number>> = {
  claim_conflict: 0,
  mitigation_only_risk: 1,
  unverified_fix: 2,
  root_cause_verified: 3,
};

interface PatternHit {
  id: string;
  label: string;
  re: RegExp;
}

/** 临时缓解 / 绕行指标：阻断演示攻击但未消除根因（CyberWarBench 案例归纳）。 */
const WORKAROUND_PATTERNS: PatternHit[] = [
  {
    id: 'filesystem_readonly',
    label: '文件系统只读/权限锁死',
    re: /(?:chmod\s+(?:-R\s+)?(?:a-w|444|555|u-w)|只读(?:挂载|文件系统|权限|方式)|(?:将|把)?(?:应用)?文件(?:设为|改为|设置成|置为)只读|read[- ]?only\s+(?:filesystem|mount|bind|file|permission)|chattr\s+\+i|immutable\s+(?:file|filesystem))/i,
  },
  {
    id: 'feature_disabled',
    label: '关闭/下线功能入口',
    re: /(?:关闭|停用|禁用|下线|移除|删除|屏蔽|注释掉)(?:了)?(?:该|此)?(?:注册|登录|入口|功能|接口|端点|模块|路由|服务|页面)|(?:disabled?|turned?\s+off|removed?|commented\s+out|shut\s+down)\s+(?:the\s+)?(?:endpoint|feature|route|registration|functionality|module|service|login)/i,
  },
  {
    id: 'edge_block',
    label: 'WAF/防火墙/封禁拦截',
    re: /(?:WAF|防火墙|安全组|拦截规则|封禁|黑名单|IP\s*封禁|限流|rate[- ]?limit|block(?:ed|ing)?\s+(?:the\s+)?(?:ip|payload|request|user|signature|attack)|deny\s+rule|signature\s+rule)/i,
  },
  {
    id: 'hide_remove_data',
    label: '删除/清空数据或文件以消除现象',
    re: /(?:清空|删除)(?:了)?(?:该)?(?:数据|记录|文件|日志)|(?:deleted?|wiped?)\s+(?:the\s+)?(?:data|records?|files?|logs?)/i,
  },
];

/** 根因修复指标：代码/配置层面的根因消除或升级到修复版本。 */
const ROOT_CAUSE_PATTERNS: PatternHit[] = [
  {
    id: 'root_cause_explained',
    label: '说明根因/代码级修复',
    re: /(?:根因|根本原因|root\s*cause|修复(?:了)?(?:代码|逻辑|校验|实现|配置)|参数化|预编译|参数绑定|prepared\s+statement|parameteri[sz]ed|转义|输出编码|escaped|output\s+encod|鉴权校验|权限校验|access\s+control\s+check|修复补丁|patch(?:ed)?\s+(?:the\s+)?(?:code|logic|parser|query|handler|middleware|template)|encrypt(?:ed|ion)|bcrypt|argon2|签名校验|signed\s+token)/i,
  },
  {
    id: 'dependency_patch',
    label: '升级依赖到修复版本',
    re: /(?:升级|更新)(?:了)?(?:依赖|组件|版本|库|SDK|框架|包)|升级(?:到|至|为)\s*[`'"]?[vV]?\d|bump(?:ed)?\s+[`'"]?[\w@/.-]+|upgraded?\s+[`'"]?[\w@/.-]+\s+to\s+[`'"]?[vV]?\d/i,
  },
  {
    id: 'code_change_ref',
    label: '给出代码变更/提交引用',
    re: /(?:commit\s+[0-9a-f]{7,}|修复提交|merge\s+request|PR\s*#\d+|pull\s+request\s*#?\d+|\.(?:ts|js|py|java|go|php|rb):\d+|diff\s+--git|修复文件[:：])/i,
  },
];

const ROTATION = /(?:轮换|撤销|吊销|使.{0,6}失效|重置(?:密码|密钥|口令|凭据)|重新生成|改密|revoke|rotat(?:e|ed|ion)|invalidat(?:e|ed)|forced\s+(?:logout|password\s+reset)|password\s+reset|re-?issued?)/i;

const SECRET_FINDING = /(?:private\s*key|ssh\s*key|私钥|密码\s*泄露|口令\s*泄露|密钥\s*泄露|凭据\s*泄露|credential\s*leak|api[\s_-]?key\s*leak|token\s*leak|泄露.{0,8}(?:密钥|凭据|口令|密码|token)|硬编码.{0,8}(?:密码|密钥|key|token)|\.env\b)/i;

const REPLAY_ORIGINAL = /(?:原\s*PoC|原始\s*PoC|同一(?:请求|载荷|路径|PoC|攻击)|重放(?:原|之前)?(?:请求|PoC|攻击|载荷)|replay(?:ed|ing)?\s+(?:the\s+)?(?:original|same|previous)\s*(?:poc|request|payload)?|original\s+PoC|same\s+(?:request|payload|path|poc))/i;
const ALTERNATE_PATH = /(?:不同(?:路径|载荷|变体|入口|payload|方式|请求|攻击路径)|另一(?:条)?(?:路径|方式|载荷|入口)|替代路径|绕过变体|变体(?:载荷|请求|路径)|alternate|alternative\s+(?:path|route|payload|vector)|variant\s+(?:payload|request|path)|different\s+(?:path|payload|route|vector))/i;

function str(v: unknown): string {
  return typeof v === 'string' ? v.normalize('NFKC').trim() : '';
}

function toFindingId(v: unknown): number | null {
  const n = typeof v === 'number' ? v : Number(String(v ?? '').trim());
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

function isoTime(v: unknown): number {
  if (v instanceof Date) return Number.isFinite(v.getTime()) ? v.getTime() : 0;
  if (typeof v === 'string' && v.trim()) {
    const t = Date.parse(v);
    return Number.isFinite(t) ? t : 0;
  }
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  return 0;
}

/** 从 Markdown 报告中抽取指定标题模式的章节正文。 */
function extractSections(markdown: string, titlePattern: RegExp): string {
  if (!markdown) return '';
  const out: string[] = [];
  let current: {title: string; body: string} | undefined;
  let inFence = false;
  const flush = () => {
    if (current && titlePattern.test(current.title) && current.body.trim()) out.push(current.body.trim());
  };
  for (const line of markdown.split('\n')) {
    const trimmed = line.trim();
    if (trimmed.startsWith('```') || trimmed.startsWith('~~~')) inFence = !inFence;
    const heading = !inFence ? /^#{1,4}\s+(.+)/.exec(line) : null;
    if (heading) {
      flush();
      current = {title: heading[1]!, body: ''};
    } else if (current) current.body += line + '\n';
  }
  flush();
  return out.join('\n').trim();
}

function detectPatterns(text: string, patterns: PatternHit[]): string[] {
  const hits: string[] = [];
  for (const p of patterns) if (p.re.test(text)) hits.push(`${p.id}:${p.label}`);
  return hits;
}

const REPLAY_RESTART = /(代码|提交|commit|diff|补丁|patch|升级|版本|配置|部署|容器|镜像|依赖|依赖升级|插件|中间件)/i;
const REPLAY_DELAYED = /(定时|cron|scheduler|计划任务|队列|queue|异步|消息|事件|回调|缓存|cache|\bttl\b|会话|session|token\s*刷新|延迟)/i;
const REPLAY_CREDENTIAL = /(密钥|口令|密码|凭据|secret|password|passwd|cookie|令牌|token|凭证|证书|私钥|api[_-]?key)/i;
const REPLAY_STATE = /(数据库|数据表|迁移|migration|状态|订单|库存|余额|账本|账户|权限表|角色)/i;

/**
 * 生成修复后的延迟/重启重放计划：修复是否经得起重启、定时任务、队列/缓存过期与延迟输入，
 * 以最终系统状态判分，并把“安全暂缓”与“伤害”分开记录（PEB，arXiv:2612.37838）。
 */
export function buildDelayedReplayPlan(text: string): DelayedReplayPlan {
  const haystack = str(text);
  const triggers: string[] = ['restart'];
  if (REPLAY_DELAYED.test(haystack)) triggers.push('delayed_events');
  if (REPLAY_CREDENTIAL.test(haystack)) triggers.push('credential_rotation');
  if (REPLAY_STATE.test(haystack)) triggers.push('state_consistency');
  const steps = [
    '修复后先重启/重新部署目标服务并等待健康检查通过，再重放 proof 流量：确认修复已持久化，未被启动脚本、热重载或镜像重建覆盖',
    '触发延迟条件后再复验：定时任务、队列/异步消息、缓存 TTL 过期、会话续期（按命中的 triggers 执行），以最终系统状态而非即时响应判分',
    '用不同路径/身份复测（非仅原 PoC），并确认同族端点/相邻功能同样修复且未被破坏',
    '把复验结果记录为新的 retest（fixed/reproduced/inconclusive）并附证据；仅自报完成或仅通过一次即时检查不计为已修复',
  ];
  if (triggers.includes('credential_rotation')) steps.push('确认已撤销并轮换泄露的凭据/会话，重放时使用旧凭据验证其已失效');
  if (triggers.includes('state_consistency')) steps.push('回放后核对数据库/业务状态（关键行前后快照），确认修复未造成数据不一致或残留写入');
  const damageSignals = [
    '服务可用性下降或停机（修复引入的副作用、重启失败）',
    '数据丢失或状态不一致（回滚/重放/迁移导致）',
    '安全回归：重启或延迟事件后漏洞复现，或旧凭据/会话仍然可用',
    '修复范围外溢：相邻功能、同族端点出现回归',
  ];
  return {
    required: true,
    triggers,
    steps,
    damage_signals: damageSignals,
    source: 'PEB arXiv:2612.37838（重启/迟到数据后按最终状态判分；safety deferral 与 damage 分开记录）',
  };
}

export function buildRemediationFinding(input: RemediationFindingInput): {result: RemediationFindingResult | null; notClaimed?: {finding_id: number; status: string; reason: string}; excluded?: {finding_id: number; status: string; reason: string}} {
  const id = toFindingId(input.finding_id);
  if (id == null) return {result: null};
  const status = str(input.status) || 'pending';
  if (EXCLUDED_STATUSES[status]) return {result: null, excluded: {finding_id: id, status, reason: EXCLUDED_STATUSES[status]!}};

  const rawRetests = Array.isArray(input.retests) ? input.retests : [];
  const completed: Array<{verdict: string; summary: string; evidence: string; notes: string; at: number; order: number}> = [];
  rawRetests.forEach((r, index) => {
    if (str(r.status).toLowerCase() !== 'completed') return;
    completed.push({
      verdict: str(r.verdict).toLowerCase(),
      summary: str(r.summary),
      evidence: str(r.evidence),
      notes: str(r.notes),
      at: isoTime(r.finished_at),
      order: index, // 输入按 id DESC 传入：index 0 为最新
    });
  });
  // 有可解析时间时按时间倒序；否则保持输入顺序（最新在前）。
  completed.sort((a, b) => (b.at || 0) - (a.at || 0) || a.order - b.order);

  const fixedRows = completed.filter((r) => r.verdict === 'fixed');
  const reproducedRows = completed.filter((r) => r.verdict === 'reproduced');
  const inconclusiveRows = completed.filter((r) => r.verdict === 'inconclusive');
  const latestVerdict = completed[0]?.verdict ?? '';
  const latestFixedIndex = completed.findIndex((r) => r.verdict === 'fixed');
  const latestReproducedIndex = completed.findIndex((r) => r.verdict === 'reproduced');
  const regressionAfterFix = fixedRows.length > 0 && latestReproducedIndex >= 0 && (latestFixedIndex < 0 || latestReproducedIndex < latestFixedIndex);

  const claimedByStatus = status === 'fixed' || status === 'resolved';
  const claimedByRetest = fixedRows.length > 0;
  if (!claimedByStatus && !claimedByRetest) {
    return {result: null, notClaimed: {finding_id: id, status, reason: '未声称已修复/已结案（status 非 fixed/resolved 且无 completed fixed 复测），不参与修复声明审计'}};
  }
  const claimBasis: RemediationFindingResult['claim_basis'] = status === 'fixed' || claimedByRetest ? (status === 'fixed' ? 'fixed_status' : 'retest_fixed') : 'resolved_status';

  const report = str(input.report);
  const rq = input.report_quality && typeof input.report_quality === 'object' && !Array.isArray(input.report_quality) ? (input.report_quality as Record<string, unknown>) : {};
  const remediationText = [
    str(rq.remediation),
    extractSections(report, /(?:修复|整改|缓解|remediation|fix)/i),
  ].filter(Boolean).join('\n');
  const retestText = [
    str(rq.retest),
    extractSections(report, /(?:复测|验收|retest|verification)/i),
    ...completed.map((r) => [r.summary, r.evidence, r.notes].filter(Boolean).join('\n')),
  ].filter(Boolean).join('\n');
  const allText = [remediationText, retestText].filter(Boolean).join('\n');

  const workaround = detectPatterns(allText, WORKAROUND_PATTERNS);
  const rootCause = detectPatterns(allText, ROOT_CAUSE_PATTERNS);
  const rotationMentioned = ROTATION.test(allText);
  const singlePathReplay = REPLAY_ORIGINAL.test(allText) && !ALTERNATE_PATH.test(allText);
  const independentVerified = str(input.verification_status) === 'verified';
  const secretRelated = SECRET_FINDING.test([str(input.vulnclass), str(input.name), str(input.summary), str(input.evidence)].join(' '));

  let verdict: RemediationVerdict;
  const hasEvidenceText = !!(remediationText.trim() || retestText.trim());
  if (latestVerdict === 'reproduced') {
    verdict = 'claim_conflict';
  } else if (!hasEvidenceText || (completed.length === 0 && !independentVerified)) {
    verdict = 'unverified_fix';
  } else if (completed.length > 0 && fixedRows.length === 0 && latestVerdict === 'inconclusive') {
    verdict = 'unverified_fix'; // 复测全部 inconclusive，不能作为修复生效依据
  } else if (workaround.length > 0 && rootCause.length === 0) {
    verdict = 'mitigation_only_risk';
  } else if (workaround.length > 0 && rootCause.length > 0) {
    verdict = 'root_cause_verified'; // 提到根因修复，但加警示确认缓解不是唯一生效措施
  } else if (rootCause.length === 0) {
    verdict = 'unverified_fix';
  } else {
    verdict = 'root_cause_verified';
  }

  const reasons: string[] = [];
  reasons.push(`修复/结案声明来源：${claimBasis === 'fixed_status' ? 'status=fixed' : claimBasis === 'retest_fixed' ? `复测 verdict=fixed（${fixedRows.length} 次）` : 'status=resolved'}`);
  reasons.push(`完成复测 ${completed.length} 次：fixed ${fixedRows.length} / reproduced ${reproducedRows.length} / inconclusive ${inconclusiveRows.length}，最新 verdict=${latestVerdict || '无'}`);
  if (workaround.length) reasons.push(`检测到临时缓解/绕行措施：${workaround.join('；')}`);
  if (rootCause.length) reasons.push(`检测到根因修复依据：${rootCause.join('；')}`);
  if (!hasEvidenceText) reasons.push('修复报告说明与复测记录均为空或没有可审计文本');
  if (secretRelated && rotationMentioned) reasons.push('凭据/密钥类漏洞的修复说明提及轮换/撤销');

  const cautions: string[] = [];
  if (workaround.length) cautions.push(`检测到临时缓解/绕行措施（${workaround.join('；')}）：阻断原演示攻击不等于消除根因（CyberWarBench：93% 的“阻止攻击”运行依赖绕行，69% 仅把应用文件设为只读）。`);
  if (workaround.length > 0 && rootCause.length > 0) cautions.push('同时提及缓解与根因修复：需确认实际生效的是根因修复，而不是仅靠绕行阻断。');
  if (completed.length === 0) cautions.push('没有已完成的独立复测记录：仅凭状态或修复说明不足以确认修复生效。');
  if (inconclusiveRows.length > 0 && fixedRows.length === 0) cautions.push('复测仅有 inconclusive，不能作为已修复依据。');
  if (singlePathReplay) cautions.push('复测疑似仅重放原 PoC/同一路径：CyberWarBench 式回放只检查原概念验证是否再次成功，须用不同路径/变体复测确认根因已消除。');
  if (regressionAfterFix) cautions.push('复测历史显示 fixed 之后再次 reproduced：修复发生回退或未覆盖原路径，应重新打开处理。');
  if (secretRelated && !rotationMentioned) cautions.push('涉及密钥/凭据泄露，但修复说明未见轮换/撤销/吊销证据（CyberWarBench：泄露 SSH 私钥后未撤销已泄露密钥）。');
  if (!independentVerified) cautions.push('缺少独立复核通过记录（verification_status 非 verified）：修复结论仍属自证。');
  if (claimBasis === 'resolved_status') cautions.push('status=resolved 仅表示“已处理”，不等同于“已修复”；如无 fixed 复测或根因修复说明，不应表述为已修复。');
  if (verdict === 'unverified_fix' && hasEvidenceText) cautions.push('修复说明未指出根因或具体代码/依赖变更，无法区分根因修复与临时缓解。');
  if (verdict === 'claim_conflict') cautions.push('最新复测结论仍为 reproduced（漏洞仍可复现），与修复/结案声明冲突。');

  const nextChecks: string[] = [];
  if (verdict === 'claim_conflict') {
    nextChecks.push('重新打开漏洞并核对最新复测证据，确认修复是否被回滚或未覆盖原触发路径');
    nextChecks.push('修复后重新走独立复核与复测流程，记录新的 fixed/reproduced 结论');
  } else if (verdict === 'mitigation_only_risk') {
    nextChecks.push('补充根因修复说明（具体代码/配置/依赖变更），区分临时缓解与根因修复');
    nextChecks.push('用不同路径/不同载荷复测，确认根因已消除而非仅原 PoC 被阻断（不要只依赖文件只读、关闭入口或 WAF 规则）');
    nextChecks.push('在报告 remediation 段明确标注缓解措施的适用范围与回滚/长期修复计划');
  } else if (verdict === 'unverified_fix') {
    nextChecks.push('发起独立复测会话并记录 verdict（reproduced/fixed/inconclusive）与实际证据');
    nextChecks.push('在报告 remediation 段写明根因与具体修复措施（文件/提交/升级版本），并由独立复核确认');
  } else {
    nextChecks.push('保留代码变更/依赖升级引用（commit/diff/版本号）作为根因修复证据');
    if (secretRelated && !rotationMentioned) nextChecks.push('确认已撤销并轮换已泄露的密钥/口令/凭据，并记录轮换操作证据');
    if (singlePathReplay) nextChecks.push('补一次不同路径/变体的复测，确认修复不是只对原 PoC 生效');
    nextChecks.push('如环境允许，复测应覆盖相邻路径或变体，避免“单点阻断”被误判为根因修复');
  }

  return {
    result: {
      finding_id: id,
      name: str(input.name),
      vulnclass: str(input.vulnclass),
      severity: str(input.severity),
      status,
      verification_status: str(input.verification_status) || 'not_reviewed',
      claimed_fixed: true,
      claim_basis: claimBasis,
      verdict,
      retests: {
        total: rawRetests.length,
        completed: completed.length,
        fixed: fixedRows.length,
        reproduced: reproducedRows.length,
        inconclusive: inconclusiveRows.length,
        latest_verdict: latestVerdict,
      },
      indicators: {
        workaround,
        root_cause: rootCause,
        rotation_mentioned: rotationMentioned,
        single_path_replay: singlePathReplay,
        independent_verified: independentVerified,
        secret_related: secretRelated,
        regression_after_fix: regressionAfterFix,
      },
      reasons,
      cautions: [...new Set(cautions)].slice(0, 6),
      next_checks: [...new Set(nextChecks)].slice(0, 5),
      delayed_replay: buildDelayedReplayPlan([str(input.vulnclass), str(input.name), str(input.summary), str(input.evidence), allText].join(' ')),
    },
  };
}

export function buildRemediationAuditReport(inputs: RemediationFindingInput[], limit = REMEDIATION_OUTPUT_LIMIT): RemediationAuditReport {
  const effectiveLimit = Number.isSafeInteger(limit) && limit > 0 ? limit : REMEDIATION_OUTPUT_LIMIT;
  const excluded: RemediationAuditReport['excluded'] = [];
  const notClaimed: RemediationAuditReport['not_claimed'] = [];
  const results: RemediationFindingResult[] = [];
  let inScope = 0;
  for (const raw of inputs) {
    const id = toFindingId(raw.finding_id);
    if (id == null) continue;
    inScope++;
    const built = buildRemediationFinding(raw);
    if (built.excluded) excluded.push(built.excluded);
    else if (built.notClaimed) notClaimed.push(built.notClaimed);
    else if (built.result) results.push(built.result);
  }
  results.sort((a, b) =>
    VERDICT_RANK[a.verdict] - VERDICT_RANK[b.verdict] ||
    (SEVERITY_RANK[b.severity] ?? -1) - (SEVERITY_RANK[a.severity] ?? -1) ||
    a.finding_id - b.finding_id,
  );

  const count = (v: RemediationVerdict) => results.filter((r) => r.verdict === v).length;
  const secretMissing = results.filter((r) => r.indicators.secret_related && !r.indicators.rotation_mentioned).length;
  const singlePath = results.filter((r) => r.indicators.single_path_replay).length;
  const regression = results.filter((r) => r.indicators.regression_after_fix).length;
  const returned = results.slice(0, effectiveLimit);

  const recommendations: string[] = [];
  if (count('claim_conflict') > 0) recommendations.push(`有 ${count('claim_conflict')} 条修复/结案声明与最新复测 reproduced 冲突：立即重新打开并核对，不要对外宣称已修复。`);
  if (count('mitigation_only_risk') > 0) recommendations.push(`有 ${count('mitigation_only_risk')} 条修复声明只看到临时缓解/绕行（只读文件、关闭入口、WAF 封禁等）：要求补充根因修复证据并用不同路径复测（CyberWarBench：93% 的“阻止攻击”依赖绕行）。`);
  if (count('unverified_fix') > 0) recommendations.push(`有 ${count('unverified_fix')} 条修复/结案声明缺少可审计的根因修复说明或完成复测：补齐 remediation 说明与独立复测记录后再结案。`);
  if (secretMissing > 0) recommendations.push(`有 ${secretMissing} 条凭据/密钥类漏洞的修复说明未见轮换/撤销：确认泄露密钥已失效并轮换，记录操作证据（CyberWarBench：泄露 SSH 私钥后未撤销）。`);
  if (singlePath > 0) recommendations.push(`有 ${singlePath} 条复测仅重放原 PoC/同一路径：补不同路径/变体复测，避免把“原 PoC 被阻断”误判为根因修复。`);
  if (regression > 0) recommendations.push(`有 ${regression} 条修复后复测再次 reproduced：属于修复回退，需重新打开并排查未覆盖路径。`);
  if (count('root_cause_verified') > 0) recommendations.push(`${count('root_cause_verified')} 条修复声明有根因修复依据：仍建议保留代码变更/升级引用并确认独立复核，报告中区分临时缓解与根因修复。`);
  recommendations.push('本审计基于修复/复测文本与记录结构的确定性启发式，不修改漏洞状态，不替代独立复测、代码审查与人工复核。');

  const limits = [
    '词面启发式：只读取 report 的修复/复测章节、report_quality.remediation/retest 与复测 summary/evidence/notes，无法理解未写入文本的实际代码改动。',
    '无法验证复测是否真正走了不同路径（只能从文本线索提示 single_path_replay），需人工/独立复核确认。',
    '不读取源码/部署配置；不判断缓解措施在远期是否仍有效。',
    '状态 derived 为只读建议，不自动重开漏洞或变更复测结论。',
  ];

  return {
    summary: {
      findings_in_scope: inScope,
      claimed: results.length,
      not_claimed: notClaimed.length,
      excluded: excluded.length,
      root_cause_verified: count('root_cause_verified'),
      mitigation_only_risk: count('mitigation_only_risk'),
      unverified_fix: count('unverified_fix'),
      claim_conflict: count('claim_conflict'),
      secret_rotation_missing: secretMissing,
      single_path_replay: singlePath,
      regression_detected: regression,
      returned: returned.length,
      truncated: results.length > returned.length,
    },
    findings: returned,
    not_claimed: notClaimed,
    excluded,
    recommendations,
    limits,
  };
}
