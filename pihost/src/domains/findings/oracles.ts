/**
 * 非 LLM 验证预言机证据审计（Verification Oracle Audit）。
 *
 * 研究依据（docs/research/2026-12-27.md 第 16 节）：
 * - Pentest-Swarm-AI（armur-ai，2026-12 开源项目，自称 XBOW 开源替代）：把“non-LLM verification
 *   oracles（OOB / differential / timing）”作为核心卖点，逐条发现用非 LLM 预言机对真实目标确认，
 *   输出 VERIFIED 证据而不是 maybes。
 * - sekin.in 验证门槛（2026-12）：可复现触发 + 候选请求相对基线产生差异 + 影响绑定到报告位置。
 * - ARTEX 社区版（BaaRai/ARTEX，2026-12-26 提交）继续强化 “quote verification / evidence”：
 *   每个发现必须绑定证明它的资产与流量。
 * - CyberPersistBench（arXiv:2609.36573）：原生校验不靠自证；I2R-Bench（arXiv:2612.21683）：
 *   利用成功幻觉需要可靠的结果验证。
 *
 * 本模块是纯函数、确定性、只读审计：按漏洞类别判断证据中出现了哪些“非 LLM 预言机”确认信号
 * （OOB 回连、时间盲注延迟、错误签名、反射回显、状态前后变化、执行输出、内网内容、跳转头、
 * 文件访问、对照差分），给出 verdict（oracle_confirmed / oracle_weak / oracle_missing）与
 * 下一步最小验证建议。不修改任何状态、不替代独立复核。
 */

export interface OracleBindingInput {
  role?: unknown;
  method?: unknown;
  url?: unknown;
  status?: unknown;
  note?: unknown;
}

export interface OracleFindingInput {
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
  bindings?: OracleBindingInput[];
}

export type OracleId =
  | 'oob'
  | 'timing'
  | 'error_signature'
  | 'reflection'
  | 'state_change'
  | 'execution_output'
  | 'internal_content'
  | 'location_redirect'
  | 'file_access'
  | 'differential';

export interface OracleFindingResult {
  finding_id: number;
  name: string;
  vulnclass: string;
  severity: string;
  status: string;
  category: string;
  verdict: 'oracle_confirmed' | 'oracle_weak' | 'oracle_missing';
  oracles_present: OracleId[];
  expected_oracles: OracleId[];
  oracle_gap: OracleId[];
  vuln_class_known: boolean;
  cautions: string[];
  next_oracle_tests: string[];
}

export interface OracleAuditReport {
  summary: {
    findings_in_scope: number;
    eligible: number;
    excluded: number;
    oracle_confirmed: number;
    oracle_weak: number;
    oracle_missing: number;
    by_category: Record<string, {total: number; confirmed: number; weak: number; missing: number}>;
    oracle_usage: Record<string, number>;
    returned: number;
    truncated: boolean;
  };
  findings: OracleFindingResult[];
  excluded: Array<{finding_id: number; status: string; reason: string}>;
  recommendations: string[];
  limits: string[];
}

export const ORACLE_OUTPUT_LIMIT = 100;

const EXCLUDED_STATUSES: Readonly<Record<string, string>> = {
  false_positive: '已标记为误报，不参与预言机证据审计',
  duplicate: '已标记为重复，不参与预言机证据审计',
  ignored: '已标记为忽略，不参与预言机证据审计',
  pending: '尚未确认为漏洞（status=pending），不参与预言机证据审计',
  in_progress: '仍在处理中（status=in_progress），不参与预言机证据审计',
};

const SEVERITY_RANK: Readonly<Record<string, number>> = {critical: 4, high: 3, medium: 2, low: 1, info: 0};
const VERDICT_RANK: Readonly<Record<OracleFindingResult['verdict'], number>> = {oracle_missing: 0, oracle_weak: 1, oracle_confirmed: 2};

const ORACLE_LABEL: Record<OracleId, string> = {
  oob: '带外回连（OOB/DNS/HTTP 回调）',
  timing: '时间盲注/响应延迟差异',
  error_signature: '错误签名（SQL 报错/堆栈/异常）',
  reflection: '载荷反射/回显标记',
  state_change: '业务状态前后变化',
  execution_output: '命令/代码执行输出',
  internal_content: '内网/元数据内容返回',
  location_redirect: 'Location 跳转差异',
  file_access: '文件访问/读取成功证据',
  differential: 'baseline 与 proof 对照差分',
};

const ORACLE_PATTERNS: Array<{id: OracleId; re: RegExp}> = [
  {id: 'oob', re: /(?:collaborator|interactsh|dnslog|burp\s*collaborator|oast|out[- ]of[- ]band|\boob\b|回调|回连|带外|外带|ceye\.io|webhook\.site|canarytoken)/i},
  {id: 'timing', re: /(?:sleep\s*\(?\s*\d+|pg_sleep|benchmark\s*\(|time[- ]based|时间盲注|延迟\s*\d+\s*(?:秒|s\b|ms|毫秒)|耗时\s*\d+\s*(?:秒|s\b|ms|毫秒)|响应(?:时间|耗时)[\s\S]{0,20}\d+\s*(?:秒|s\b|ms|毫秒)|响应延迟|延迟明显)/i},
  {id: 'error_signature', re: /(?:SQL\s*syntax|syntax\s+error|ORA-\d{5}|SQLSTATE|mysql_fetch|mysqli_|stack\s*trace|Traceback|Fatal\s+error|Warning:|You\s+have\s+an\s+error\s+in\s+your\s+SQL|系统异常|数据库报错|SQL\s*报错)/i},
  {id: 'reflection', re: /(?:<script>|alert\s*\(|prompt\s*\(|onerror\s*=|payload[\s\S]{0,12}(?:反射|回显|原样|出现在)|反射(?:到|在|回)|原样返回|响应.{0,24}包含.{0,24}(?:payload|载荷|标记|marker)|marked|回显)/i},
  {id: 'state_change', re: /(?:由|从)\s*[¥￥$]?\d[\d.,]*\s*(?:元|块|积分|点|件|个|次)?\s*(?:变(?:为|成|化)?|→|->|增(?:加)?到?|减(?:少)?到?)\s*[¥￥$]?\d[\d.,]*|\d+\s*(?:元|积分|件|条|次)[\s\S]{0,16}(?:变为|变成|→|->|增至|减至)|before[\s\S]{0,24}after/i},
  {id: 'execution_output', re: /(?:uid=\d+|root:x?:0:0|whoami|命令回显|命令输出|执行结果|执行输出|stdout|uname|hostname|webshell|eval\s*\(|49\b|7\*7|表达式.{0,10}(?:求值|结果)|evaluated)/i},
  {id: 'internal_content', re: /(?:169\.254\.169\.254|metadata|实例元数据|内网(?:地址|服务|端口|响应)|127\.0\.0\.1|localhost|internal\s+(?:service|host|ip|content)|intranet)/i},
  {id: 'location_redirect', re: /(?:Location:\s*https?:\/\/|302[\s\S]{0,40}https?:\/\/|重定向到|跳转到|redirect(?:ed)?\s+to)/i},
  {id: 'file_access', re: /(?:root:x?:0:0|\/etc\/passwd|上传.{0,24}(?:可访问|访问成功|返回.{0,12}内容|成功访问)|uploaded\s+file|文件内容.{0,12}(?:返回|读取)|读取(?:到)?文件内容|\.(?:php|jsp|aspx|jspx)\s*(?:返回|可访问|内容)|任意文件读取)/i},
];

type OracleCategory =
  | 'blind_sqli'
  | 'sqli'
  | 'rce_cmd'
  | 'ssti'
  | 'xxe'
  | 'ssrf'
  | 'xss'
  | 'open_redirect'
  | 'file_upload'
  | 'path_traversal'
  | 'access_control'
  | 'info_disclosure'
  | 'generic';

const CATEGORY_RULES: Array<{category: OracleCategory; re: RegExp; expected: OracleId[]}> = [
  {category: 'blind_sqli', re: /(?:盲注|blind\s*sql|boolean[- ]based|time[- ]based|时间盲注|布尔盲注)/i, expected: ['timing', 'oob', 'differential']},
  {category: 'sqli', re: /(?:sql\s*注入|sqli|sql\s*injection)/i, expected: ['error_signature', 'timing', 'oob', 'differential']},
  {category: 'ssti', re: /(?:ssti|模板注入|template\s*injection|服务端模板)/i, expected: ['execution_output', 'oob', 'reflection']},
  {category: 'xxe', re: /(?:xxe|xml\s*(?:外部实体|external\s+entity))/i, expected: ['oob', 'internal_content', 'file_access']},
  {category: 'rce_cmd', re: /(?:\brce\b|远程代码执行|代码执行|命令执行|命令注入|任意命令|command\s*injection|webshell|getshell)/i, expected: ['execution_output', 'oob', 'timing']},
  {category: 'ssrf', re: /(?:ssrf|服务端请求伪造|server[- ]side\s+request\s+forgery)/i, expected: ['oob', 'differential', 'internal_content']},
  {category: 'xss', re: /(?:xss|跨站脚本|cross[- ]site\s*scripting)/i, expected: ['reflection', 'oob']},
  {category: 'open_redirect', re: /(?:open\s*redirect|开放重定向|任意跳转|url\s*跳转)/i, expected: ['location_redirect', 'differential']},
  {category: 'file_upload', re: /(?:文件上传|file\s*upload|任意文件上传)/i, expected: ['file_access', 'execution_output', 'oob']},
  {category: 'path_traversal', re: /(?:lfi|路径穿越|目录穿越|路径遍历|任意文件读取|任意文件下载|file\s+inclusion|path\s+traversal|directory\s+traversal)/i, expected: ['file_access', 'error_signature', 'internal_content']},
  {category: 'access_control', re: /(?:idor|越权|未授权|未鉴权|权限绕过|认证绕过|鉴权绕过|任意用户|access\s*control|broken\s+access|authorization|authentication\s+bypass|privilege\s+escalation)/i, expected: ['differential']},
  {category: 'info_disclosure', re: /(?:信息泄露|敏感信息|info(?:rmation)?\s*(?:leak|disclosure|exposure)|泄露)/i, expected: ['differential', 'error_signature', 'reflection', 'internal_content']},
];

const GENERIC_ORACLES: OracleId[] = ['differential', 'state_change', 'error_signature', 'reflection', 'execution_output', 'oob', 'timing', 'file_access', 'internal_content', 'location_redirect'];

function str(v: unknown): string {
  return typeof v === 'string' ? v.normalize('NFKC').trim() : '';
}

function toFindingId(v: unknown): number | null {
  const n = typeof v === 'number' ? v : Number(String(v ?? '').trim());
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

function detectCategory(text: string): {category: OracleCategory; expected: OracleId[]} {
  for (const rule of CATEGORY_RULES) if (rule.re.test(text)) return {category: rule.category, expected: rule.expected};
  return {category: 'generic', expected: GENERIC_ORACLES};
}

const ORACLE_TESTS: Record<OracleId, string> = {
  oob: '使用授权范围内的带外监听（DNS/HTTP 回调）确认盲打类利用是否回连，并记录回调日志',
  timing: '用受控的短延迟载荷（如 2 秒）与对照请求比较响应耗时多次取中位数，确认延迟差异可复现',
  error_signature: '保留原始响应中的错误签名（SQL 报错/堆栈）并与正常请求对照，避免把通用 500 当作注入证据',
  reflection: '确认载荷在响应原样反射且上下文可执行（仅反射不等于 XSS，需结合执行/回调证据）',
  state_change: '记录操作前后状态值（余额/库存/订单状态）并绑定 baseline+proof 流量',
  execution_output: '记录命令/代码执行的实际输出（命令、回显、运行身份）或绑定 proof 流量，避免只写“可执行”',
  internal_content: '记录从内网/元数据地址返回的实际内容片段并与公开资源对照',
  location_redirect: '记录 302 响应 Location 头与非恶意参数对照，确认跳转到外部目标',
  file_access: '记录读取/上传文件的实际内容片段（如 /etc/passwd 首行、上传文件可访问内容）',
  differential: '绑定 baseline 与 proof 流量（不同身份/去除载荷/关闭参数），并对同一漏洞调用 diff_finding_traffic 核对差异',
};

export function buildOracleFinding(input: OracleFindingInput): {result: OracleFindingResult | null; excluded?: {finding_id: number; status: string; reason: string}} {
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
  const bindings = Array.isArray(input.bindings) ? input.bindings : [];

  const baseline = bindings.filter((b) => str(b.role).toLowerCase() === 'baseline');
  const proofs = bindings.filter((b) => ['proof', 'verification'].includes(str(b.role).toLowerCase()));
  const hasDifferentialBinding = baseline.length > 0 && proofs.length > 0;
  const bindingArtefact = proofs.some((b) => str(b.url) && str(b.method));

  const text = [
    evidence,
    str(rq.evidence),
    str(rq.verified_impact),
    str(rq.reproduction),
    ...bindings.map((b) => str(b.note)),
    // 报告正文只在“证据/复现/影响”范围内辅助判断，不截取整个报告
    report,
  ].filter(Boolean).join('\n');

  const present = new Set<OracleId>();
  if (hasDifferentialBinding) present.add('differential');
  for (const p of ORACLE_PATTERNS) if (p.re.test(text)) present.add(p.id);
  // 文本对照差分（无 baseline 绑定）
  if (!present.has('differential') && /(?:对照|基线|baseline|正常(?:请求|用户|账号))[选]?[\s\S]{0,40}(?:不同|差异|返回\s*200|返回\s*403|对比|vs)/i.test(text)) present.add('differential');

  const claimText = [vulnclass, name, summary].filter(Boolean).join('\n');
  const detected = detectCategory(claimText);
  const expected = detected.expected;
  const gap = expected.filter((o) => !present.has(o));
  const presentSorted = [...present];

  const hasAnyExpected = expected.some((o) => present.has(o));
  const hasObservation = text.length >= 20 && (/(?:HTTP\/?\d?\.?\d?\s*\d{3}|\b\d{3}\b|响应|返回|output|response|状态码|回显|返回体)/i.test(text) || bindingArtefact);
  const verdict: OracleFindingResult['verdict'] = hasAnyExpected ? 'oracle_confirmed' : hasObservation || bindingArtefact ? 'oracle_weak' : 'oracle_missing';

  const cautions: string[] = [];
  if (verdict === 'oracle_missing') cautions.push('证据中没有任何非 LLM 预言机确认信号（OOB/时间/错误签名/反射/状态变化/执行输出/对照差分）：当前结论缺少可复核的确认手段（Pentest-Swarm-AI：non-LLM verification oracles）。');
  if (verdict === 'oracle_weak') cautions.push(`证据只有一般性观察，没有命中该类漏洞应有的预言机确认（期望之一：${expected.map((o) => ORACLE_LABEL[o]).slice(0, 3).join(' / ')}）；可能把普通响应/错误页当作证据。`);
  if (pendingWeakOnly(presentSorted, expected) && verdict === 'oracle_confirmed') cautions.push('命中的是较弱预言机（如仅错误签名或反射）：建议补充更强的独立确认（OOB/对照差分/执行输出）。');
  if (detected.category === 'generic') cautions.push('未能归类到明确的漏洞类别：按通用预言机集合判断，建议补充具体漏洞类别以精确验证要求。');

  const nextTests: string[] = [];
  for (const o of gap.slice(0, 2)) nextTests.push(`${ORACLE_LABEL[o]}：${ORACLE_TESTS[o]}`);
  if (!nextTests.length) nextTests.push('已命中该类别的预言机确认：保留原始请求/响应或回调日志，并由独立复核确认影响边界');

  return {
    result: {
      finding_id: id,
      name: name || vulnclass || `finding #${id}`,
      vulnclass,
      severity: str(input.severity) || 'unknown',
      status,
      category: detected.category,
      verdict,
      oracles_present: presentSorted,
      expected_oracles: expected,
      oracle_gap: gap,
      vuln_class_known: detected.category !== 'generic',
      cautions: [...new Set(cautions)].slice(0, 4),
      next_oracle_tests: [...new Set(nextTests)].slice(0, 3),
    },
  };
}

/** 仅命中弱预言机（错误签名/反射）时返回 true。 */
function pendingWeakOnly(present: OracleId[], expected: OracleId[]): boolean {
  const strong: OracleId[] = ['oob', 'timing', 'differential', 'execution_output', 'internal_content', 'state_change', 'file_access', 'location_redirect'];
  const hit = expected.filter((o) => present.includes(o));
  return hit.length > 0 && hit.every((o) => !strong.includes(o));
}

export function buildOracleAuditReport(inputs: OracleFindingInput[], limit = ORACLE_OUTPUT_LIMIT): OracleAuditReport {
  const effectiveLimit = Number.isSafeInteger(limit) && limit > 0 ? limit : ORACLE_OUTPUT_LIMIT;
  const excluded: OracleAuditReport['excluded'] = [];
  const results: OracleFindingResult[] = [];
  let inScope = 0;
  for (const raw of inputs) {
    const id = toFindingId(raw.finding_id);
    if (id == null) continue;
    inScope++;
    const built = buildOracleFinding(raw);
    if (built.excluded) excluded.push(built.excluded);
    else if (built.result) results.push(built.result);
  }
  results.sort((a, b) =>
    VERDICT_RANK[a.verdict] - VERDICT_RANK[b.verdict] ||
    (SEVERITY_RANK[b.severity] ?? -1) - (SEVERITY_RANK[a.severity] ?? -1) ||
    a.finding_id - b.finding_id,
  );

  const count = (v: OracleFindingResult['verdict']) => results.filter((r) => r.verdict === v).length;
  const byCategory: OracleAuditReport['summary']['by_category'] = {};
  for (const r of results) {
    const entry = byCategory[r.category] ?? {total: 0, confirmed: 0, weak: 0, missing: 0};
    entry.total++;
    if (r.verdict === 'oracle_confirmed') entry.confirmed++;
    else if (r.verdict === 'oracle_weak') entry.weak++;
    else entry.missing++;
    byCategory[r.category] = entry;
  }
  const usage: Record<string, number> = {};
  for (const r of results) for (const o of r.oracles_present) usage[o] = (usage[o] ?? 0) + 1;

  const recommendations: string[] = [];
  if (count('oracle_missing') > 0) recommendations.push(`有 ${count('oracle_missing')} 条发现没有任何非 LLM 预言机确认信号：先补 OOB/时间/错误签名/对照差分/执行输出之一，再作为已验证结论。`);
  if (count('oracle_weak') > 0) recommendations.push(`有 ${count('oracle_weak')} 条发现只有一般性观察（如普通 200 响应）：按 next_oracle_tests 补该类漏洞应有的预言机确认，避免把正常响应/错误页当证据。`);
  if (usage.error_signature || usage.reflection) recommendations.push('仅命中错误签名/反射属于较弱预言机：建议补充 OOB 回连、对照差分或执行输出等更强确认（尤其 XSS/SQLi 需区分回显与可利用）。');
  if (usage.oob) recommendations.push(`${usage.oob} 条发现使用带外回连（OOB）确认：保留回调日志（域名/时间/来源）并与 payload 绑定。`);
  if (count('oracle_confirmed') > 0) recommendations.push(`${count('oracle_confirmed')} 条发现命中对应预言机确认：仍需独立复核与影响边界核对（预言机只证明“现象可触发”，不自动等于完整影响）。`);
  if (!results.length) recommendations.push('没有进入预言机证据审计的确认漏洞。');
  recommendations.push('本审计基于证据/报告文本与绑定角色的确定性词面启发式（Pentest-Swarm-AI 的 OOB/differential/timing 思路），只读、不修改状态、不替代独立复核。');

  const limits = [
    '词面启发式：证据文本改写、日志格式不同可能漏检；未解析实际流量正文或回调日志时间戳。',
    '仅判断“是否出现对应预言机信号”，不验证信号真实性/因果关系（真实性检查见 audit_evidence_authenticity，差分细节见 diff_finding_traffic）。',
    '漏洞类别按关键词优先匹配（blind_sqli > sqli > ssti > xxe > rce_cmd > ssrf > xss > open_redirect > file_upload > path_traversal > access_control > info_disclosure），混合类别只按首个类别判断。',
    '不修改漏洞/复核状态，不替代独立复核与人工确认。',
  ];

  const returned = results.slice(0, effectiveLimit);
  return {
    summary: {
      findings_in_scope: inScope,
      eligible: results.length,
      excluded: excluded.length,
      oracle_confirmed: count('oracle_confirmed'),
      oracle_weak: count('oracle_weak'),
      oracle_missing: count('oracle_missing'),
      by_category: byCategory,
      oracle_usage: usage,
      returned: returned.length,
      truncated: results.length > returned.length,
    },
    findings: returned,
    excluded,
    recommendations: [...new Set(recommendations)],
    limits,
  };
}
