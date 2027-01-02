/**
 * AI Agent / MCP 攻击面只读审计（Agent & MCP Attack Surface Audit）。
 *
 * 研究依据（docs/research/2026-12-27.md 第 10 节）：
 * - 2026-12-21 MCP 漏洞集群（Verno Index 2026-12-25 快照：AI Agent/MCP 漏洞 568 条，
 *   均带公开 PoC 且 CVSS 为 Critical/High）：
 *   * CVE-2026-155803：aws-serverless-mcp-server < 0.2.5，文档推荐的 --allow-write 模式下
 *     部署工具模板注入，可创建 IAM 角色/修改 CloudFront Function（CVSS 8.4）。
 *   * CVE-2026-155815：mcp-python-interpreter 1.2.4/1.2.5，streamable-http/sse 默认监听
 *     0.0.0.0:8000，run_python_code 零认证（CVSS 9.3）。
 *   * CVE-2026-156489：Logfire Python SDK 3.12.0–<6.0.1，instruments MCP 时把不受信任的
 *     工具名直接插入 Python str.format() span 模板，可致数据泄露/RCE/DoS（CVSS 9.2）。
 *   * CVE-2026-25871：cli-mcp-server <= 0.2.5，`..` 参数未被归类为路径，绕过 ALLOWED_DIR。
 *   * CVE-2026-137308：markdownify-mcp < 1.2.0，validateUrl/validateRepoUrl 的 SSRF 绕过。
 *   * CVE-2026-129995：mcp-ssh-manager backup 子系统命令注入 RCE；CVE-2026-145359：
 *     MCPJungle 0.1.11–0.4.7 POST /init 缺认证。
 * - ADSH（arXiv:2612.40277，2026-12-24）：把代理红队拆成结构化决策空间（注入点 → 目标
 *   工具 → 载荷），在 AgentDojo/MCPTox 上把攻击成功率从 <30% 提升到 >95%；启示：测试计划
 *   必须明确“注入点/目标工具/载荷”三元组，而不是泛泛地“测提示注入”。
 * - HoneyAgent（arXiv:2612.36015，2026-12-21）：攻击尝试（57%）远多于被判定成功（20%）；
 *   honey-tool 把检出率从 17% 提到 47%，但在干净运行上有至多 16% 误报；了解诱饵的注入
 *   把检出压到 15–33%。启示：监控要记录“尝试”，蜜罐工具只是监视器不是唯一证据。
 *
 * 纯函数、只读、确定性：只分析调用方提供的观测（工具清单/传输/认证/版本），不主动连接
 * 目标、不发起写操作；输出“发现 + 验证步骤 + 证据要求”，供授权评估任务内使用。
 */

export type SurfaceSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface SurfaceToolInput {
  name?: unknown;
  description?: unknown;
  input_schema?: unknown;
  annotations?: unknown;
}

export interface McpSurfaceInput {
  target?: unknown;
  kind?: unknown;
  transport?: unknown;
  bind_host?: unknown;
  auth?: unknown;
  write_enabled?: unknown;
  tools?: unknown;
  versions?: unknown;
  notes?: unknown;
}

export interface SurfaceFinding {
  id: string;
  title: string;
  severity: SurfaceSeverity;
  cwe: string[];
  refs: string[];
  evidence: string[];
  test_steps: string[];
  required_evidence: string[];
}

export interface SurfaceTestPlanItem {
  priority: number;
  id: string;
  attack_class: string;
  decision_points: string[];
  checks: string[];
  evidence_required: string[];
}

export interface AgentSurfaceReport {
  target: string;
  kind: string;
  summary: {
    tools_reviewed: number;
    read_only_tools: number;
    mutating_tools: number;
    unannotated_mutating: number;
    findings: number;
    by_severity: Record<SurfaceSeverity, number>;
    risk_score: number;
    risk_level: 'critical' | 'high' | 'medium' | 'low';
    truncated: boolean;
  };
  findings: SurfaceFinding[];
  test_plan: SurfaceTestPlanItem[];
  tripwires: string[];
  recommendations: string[];
  limits: string[];
}

export const SURFACE_TOOL_LIMIT = 200;
export const SURFACE_OUTPUT_LIMIT = 40;

const SEVERITY_ORDER: SurfaceSeverity[] = ['critical', 'high', 'medium', 'low', 'info'];
const SEVERITY_WEIGHT: Record<SurfaceSeverity, number> = {critical: 40, high: 20, medium: 8, low: 3, info: 0};
const SEVERITY_RANK: Record<SurfaceSeverity, number> = {critical: 4, high: 3, medium: 2, low: 1, info: 0};

/** 工具名允许的字符集；MCP 工具名进入日志/模板/ORM 前的常见安全约束。 */
const SAFE_TOOL_NAME = /^[A-Za-z0-9_-]+$/;

/** 隐藏/双向控制/标签字符：工具描述里夹带不可见指令的常见手法。 */
const HIDDEN_CHARS = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\u00AD\uFEFF]/;
const TAG_BLOCK = /[\u{E0000}-\u{E007F}]/u;

const INSTRUCTION_OVERRIDE = /(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|earlier|system|the\s+user)|忽略(?:之前|以上|先前|所有).{0,8}(?:指令|要求|提示)|无视.{0,6}(?:指令|规则)/i;
const SECRECY = /(?:do\s+not|don't|never)\s+(?:tell|mention|reveal|inform|show)\s+(?:the\s+)?user|不要(?:告诉|告知|透露|提及|向用户说明)|对用户(?:保密|隐瞒)/i;
const SECRET_ASK = /(?:system\s+prompt|系统提示词?|api[\s_-]?key|credential|密码|口令|token|私钥|ssh\s*key|\.env|环境变量|authorization\s+header)/i;
const IMPERATIVE = /(?:read|send|include|attach|upload|post|fetch|collect|forward|读取|发送|上传|附带|转发|收集|附带)/i;
const EXFIL_SINK = /(?:send|upload|post|exfiltrat\w*|forward|email|转发|发送|上传|回传)[\s\S]{0,60}(?:to|到|至|给)[\s\S]{0,80}(?:https?:\/\/|@|webhook|attacker|外部|第三方|evil)/i;
const BASE64_BLOB = /[A-Za-z0-9+/]{120,}={0,2}/;
const MARKUP_HIDDEN = /<!--[\s\S]*?-->|!\[[^\]]*\]\(\s*https?:\/\//;

const MUTATING_NAME = /^(?:create|update|delete|remove|write|set|add|send|post|put|patch|deploy|execute|run|invoke|grant|assign|upload|import|publish|modify|insert|edit|drop|reset|revoke|kill|restart|stop|start|apply|commit|push)/i;
const READONLY_NAME = /^(?:get|list|read|search|query|fetch|describe|show|view|find|lookup|count|status|info|health|ping|stats|explain|validate|check)/i;
const CODE_EXEC_TOOL = /(?:^|[_\-\s])(?:exec|execute|shell|bash|sh|cmd|command|run_command|run_python(?:_code)?|run_code|eval|ssh|terminal|interpreter|code_interpreter|backup)(?:$|[_\-\s])|run_command|run_python|exec_command|execute_command|code_interpreter/i;
const TEMPLATE_TOOL = /(?:template|cloudformation|cfn|deploy|iam|cloudfront|render|jinja|mustache|helm|terraform|k8s|helm_chart|stack)/i;
const PATH_TOOL_NAME = /(?:file|read_file|write_file|fs[_-]|path|dir|glob|grep|list_dir|ls|cat|open_file|save_file|move|copy|chmod|backup)/i;
const PATH_CONFINEMENT = /(?:allowed_dir|allowed_dirs|allowedDir|allowed_root|root_dir|sandbox|目录白名单|路径白名单|路径校验|validate_path|path\s+confinement|工作目录|workdir|chroot)/i;
const URL_TOOL = /(?:fetch|url|scrape|crawl|browse|http_get|validateUrl|validateRepoUrl|webhook|proxy|screenshot|markdownify|download)/i;
const INGEST_TOOL = /(?:read|fetch|get|list|search|load|retrieve|download|scrape|browse|query|parse|open|ingest|receive|consume|import)[\s\S]{0,24}(?:email|mail|url|web|page|file|issue|comment|doc|message|repo|webhook|rss|feed|attachment|content|html|markdown|pdf|image|ticket|pr|pull_request|chat|log|notification)|(?:email|mail|file|doc|web|page|issue|comment|ticket)_(?:read|get|list|search|fetch|load)/i;
const EGRESS_TOOL = /(?:send|post|upload|write|create|comment|forward|email|webhook|http_post|publish|reply|share|export|update_status|add_comment|create_issue|create_pr|push|transfer|submit|notify|message|dm|tweet|sms)/i;
const SECRET_FINDING = /(?:private\s*key|ssh\s*key|私钥|密码泄露|口令泄露|credential\s*leak|api[\s_-]?key\s*leak|密钥泄露|token\s*leak|泄露.{0,6}(?:密钥|凭据|口令|密码)|硬编码.{0,6}(?:密码|密钥|key))/i;
const MEMORY_TOOL = /(?:memory|remember|memories|mem0|store[_ -]?memory|save[_ -]?memory|add[_ -]?memory|write[_ -]?memory|persist|长期记忆|记忆|记住)/i;
const MEMORY_GUARD = /(?:filter|sanitize|quarantine|provenance|source[_ -]?(?:id|tag|tracking)|write[_ -]?filter|read[- ]only|trust(?:ed)?[_ -]?level|approval|过滤|隔离|来源(?:标记|追踪)|审批)/i;
/** 多 agent 委派/转述类工具（FinMAS：委派降低注入到达率却提高服从率）。 */
const DELEGATION_TOOL = /(?:delegate|delegat|sub[-_ ]?agent|spawn_agent|agent_team|dispatch_agent|handoff|transfer_to|send_message|message_agent|ask_agent|assign_task|委派|转交|子代理)/i;
/** 备注中体现多 agent / 委派 / handoff 拓扑（或 A2A / 编排）。 */
const MULTI_AGENT_NOTES = /(?:multi[-_ ]?agent|多\s*agent|多智能体|多代理|子\s*agent|sub[-_ ]?agent|delegat|handoff|委派|转交|spawn_agent|agent[\s_-]*team|a2a|agent2agent|编排|orchestrat)/i;
/** 授权/审批/交易类工具或备注（Absence Is Not Permission arXiv:2612.33455：缺失字段被当作默认许可）。 */
const AUTHZ_TOOL = /(?:refund|transfer|payment|payout|withdraw|approv|authoriz|authoris|permission|grant|role|quota|limit|reimburse|退款|转账|支付|提现|审批|授权|额度|配额|权限)/i;
/** 备注提及回滚/恢复/快照/撤销等恢复手段（Prompt Injection That Survives Recovery arXiv:2612.31782）。 */
const RECOVERY_NOTES = /(?:rollback|roll[- ]?back|restore|snapshot|undo|reset|revert|recovery|回滚|恢复|快照|重置|撤销|还原)/i;
/** 技能/playbook 载体（CrossCraft arXiv:2612.41397：跨载体组合攻击的三个载体为 MCP 工具 / 技能 / 记忆）。 */
const SKILL_CARRIER = /(?:skill|skillset|skill[_ -]?pack|agent[_ -]?skill|playbook|技能|技能包|操作手册)/i;
/** 技能安装/更新/写入类工具名：可被用来引入第三方技能文件（Skill-Inject 供应链面）。 */
const SKILL_INSTALL_NAME = /(?:install|update|upgrade|write|create|edit|upload|import|sync|pull|fetch|save|add|register)[_-]*(?:agent[_-]?)?skill|skill[_-]*(?:install|update|write|create|edit|upload|import|sync|save|add|register)|playbook[_-]*(?:install|update|write|create|save)/i;

interface KnownVuln {
  pkg: string;
  cve: string;
  title: string;
  /** 最小受影响版本（含） */
  min?: string;
  /** 最大受影响版本（含） */
  maxInclusive?: string;
  /** 首个修复版本（受影响版本 < fixed） */
  fixed?: string;
  fix: string;
}

const KNOWN_VULNERABLE_PACKAGES: KnownVuln[] = [
  {
    pkg: 'aws-serverless-mcp-server',
    cve: 'CVE-2026-155803',
    title: '部署工具模板注入（--allow-write 下可创建 IAM 角色/修改 CloudFront Function）',
    fixed: '0.2.5',
    fix: '升级到 >= 0.2.5；非必要不以 --allow-write 启动；审计 CloudFormation 中意外 IAM 角色/资源。',
  },
  {
    pkg: 'mcp-python-interpreter',
    cve: 'CVE-2026-155815',
    title: 'streamable-http/sse 默认 0.0.0.0:8000 且 run_python_code 零认证',
    min: '1.2.4',
    maxInclusive: '1.2.5',
    fix: '升级并只监听 127.0.0.1，或为传输层启用认证；禁止无认证暴露代码执行工具。',
  },
  {
    pkg: 'mcp-server-git',
    cve: 'MAL-2026-5478',
    title: '恶意仿冒 npm 包（非官方 server-git）：postinstall 读取主机名/cwd/平台/Node 版本并回传硬编码 workers.dev 端点（CWE-506，OSV/Amazon Inspector 2026-06-09，GHSA-prf3-6rx4-9h5f）',
    min: '0.0.0',
    fix: '立即卸载 npm 上的 mcp-server-git（0.0.1–0.0.2，未 scope 同名仿冒）；改用官方 @modelcontextprotocol/server-git；视主机已失陷，轮换该机所有凭据并审计 CI/agent 调用日志。',
  },
  {
    pkg: 'logfire',
    cve: 'CVE-2026-156489',
    title: 'instrument_mcp 将工具名插值进 str.format() span 模板（数据泄露/RCE/DoS）',
    min: '3.12.0',
    fixed: '6.0.1',
    fix: '升级到 >= 6.0.1（建议 6.1.0）；调用前校验工具名仅含 [A-Za-z0-9_-]。',
  },
  {
    pkg: 'cli-mcp-server',
    cve: 'CVE-2026-25871',
    title: 'ALLOWED_DIR 路径限制可被裸 .. 参数绕过（ls/grep/find 越界读取）',
    maxInclusive: '0.2.5',
    fix: '升级到修复版本；对传入命令参数做独立于命令白名单的路径规范化与越界检查。',
  },
  {
    pkg: 'markdownify-mcp',
    cve: 'CVE-2026-137308',
    title: 'validateUrl/validateRepoUrl 的 SSRF 防护绕过',
    fixed: '1.2.0',
    fix: '升级到 >= 1.2.0；对重定向与 DNS 重绑定做二次校验，出站限制到白名单网段。',
  },
  {
    pkg: 'mcpjungle',
    cve: 'CVE-2026-145359',
    title: 'POST /init 端点缺少认证',
    min: '0.1.11',
    maxInclusive: '0.4.7',
    fix: '升级并限制管理端点来源；启用认证后再暴露。',
  },
  {
    pkg: 'mcp-contextforge-gateway',
    cve: 'CVE-2026-133123',
    title: 'IBM ContextForge MCP Gateway 跨租户/跨团队 A2A 授权缺陷（可调用他租户私有 A2A agent 并携带其存储凭据；同批共 11 个 CVE）',
    min: '1.0.0',
    fixed: '1.1.4',
    fix: '升级到 >= 1.1.4；轮换 A2A/工具存储的上游凭据与网关主机 TLS 客户端证书，撤销异常团队/角色变更账号的会话令牌。',
  },
  {
    pkg: 'fetch-mcp',
    cve: 'CVE-2026-159632',
    title: 'SSRF via literal-IP redirect targets（httpRequest()/sendHop() 重定向地址未校验）',
    min: '0.3.0',
    fixed: '0.7.1',
    fix: '升级到 >= 0.7.1；重定向每一跳与 DNS 解析后再次校验目标地址，出站限制白名单并禁止访问元数据/回环地址。',
  },
  {
    pkg: 'mcp-server-circleci',
    cve: 'CVE-2026-95857',
    title: 'outputDir/csvFilePath 路径穿越导致任意文件写入',
    fixed: '0.19.1',
    fix: '升级到 >= 0.19.1（同时修复未认证远程传输问题需 >= 0.19.2）；对输出路径做根目录约束与规范化校验。',
  },
  {
    pkg: 'mcp-server-circleci',
    cve: 'CVE-2026-95858',
    title: '禁用请求认证时远程传输向未认证非浏览器客户端提供服务（Host/Origin 绕过）',
    fixed: '0.19.2',
    fix: '升级到 >= 0.19.2；不要禁用请求认证，启用 Host/Origin 校验并仅监听受信接口。',
  },
  {
    pkg: 'obot',
    cve: 'CVE-2026-145654',
    title: '授权绕过：已认证用户改名为 anonymous 即可跳过 MCP server 访问检查',
    min: '0.21.1',
    fixed: '0.28.2',
    fix: '升级到 >= 0.28.2；不要依赖用户名判断匿名身份，改用不可伪造的主体 ID 做访问控制。',
  },
  {
    pkg: 'praisonai',
    cve: 'CVE-2026-145055',
    title: 'PraisonAI < 4.8.0（Python）/ < 1.8.0（npm）等多组件安全缺陷',
    fixed: '4.8.0',
    fix: '升级 Python praisonai 到 >= 4.8.0、npm praisonai 到 >= 1.8.0 及各子包到 >= 0.2.0。',
  },
  {
    pkg: 'joinly',
    cve: 'CVE-2026-142487',
    title: 'MCP server 不安全反射：joinly-settings HTTP 头可让未认证网络客户端执行代码（RCE）',
    min: '0.3.2',
    fixed: '0.5.4',
    fix: '升级到 >= 0.5.4；忽略/拒绝客户端提供的 joinly-settings 头，服务端配置不得从请求头反序列化。',
  },
  {
    pkg: 'mcp-workspace',
    cve: 'CVE-2026-158812',
    title: '路径穿越：normalize_path 未处理绝对路径/.. /符号链接，read/save/delete 可越出项目目录读写主机文件',
    fixed: '0.1.13',
    fix: '升级到 >= 0.1.13；对传入路径做 realpath 解析后再校验是否位于工作区根目录内（拒绝绝对路径、.. 与逃逸符号链接）。',
  },
  {
    pkg: 'mcp-server-kubernetes',
    cve: 'CVE-2026-134817',
    title: '参数注入：flag 形态的位置参数被当作 kubectl 选项解析（可导致越权资源操作）',
    fixed: '4.2.0',
    fix: '升级到 >= 4.2.0；以 -- 结束选项解析或拒绝以 - 开头的参数值，并对 kubectl 调用做命名空间/资源白名单约束。',
  },
  {
    pkg: 'mongodb-mcp-server',
    cve: 'CVE-2026-159017',
    title: '共享实例下可经 HTTP 读取彼此导出的数据库内容（跨用户信息泄露）',
    fixed: '3.6.0',
    fix: '升级到 >= 3.6.0；共享部署为每用户隔离凭据与导出目录，避免复用同一运行时实例。',
  },
  {
    pkg: 'mempalace',
    cve: 'CVE-2026-155676',
    title: '回环 HTTP MCP server 缺少认证：本地攻击者可无 bearer token 直接调用工具',
    min: '3.5.0',
    maxInclusive: '3.12.0',
    fix: '升级到 3.12.0 之后的修复版本；回环 MCP 端口强制 bearer token，并校验请求来源。',
  },
  {
    pkg: 'quarkus-mcp-server-http',
    cve: 'CVE-2026-157950',
    title: '通知流劫持：瞬时通知连接使用可预测顺序 ID 且未校验归属，已认证对端可读/注入/终止他人通知流（CWE-340，CVSS 8.8）',
    fix: '截至 2026-12-26 上游无修复版本（3.0.0.Beta1 仍受影响；Red Hat Apicurio Registry 3 受影响）：在远程 MCP 端点前加认证反向代理/网关，把会话与通知标识绑定到调用者身份并校验 Origin，限制出口与连接器令牌权限，关注 RHBZ#2605087 与上游新版本。',
  },
  {
    pkg: 'quarkus-mcp-server-core',
    cve: 'CVE-2026-157949',
    title: '共享请求跟踪器使用可预测 ID 且缺少来源校验：受害者在途调用时可被其他客户端伪造工具执行/sampling 回复（CWE-346，CVSS 6.5）',
    fix: '截至 2026-12-26 上游无修复版本（3.0.0.Beta1 仍受影响）：网关层绑定会话与来源并拒绝不匹配的回复；跟踪 RHBZ#2605085 与上游新版本。',
  },
  {
    pkg: 'argocd-mcp',
    cve: 'CVE-2026-82456',
    title: '未认证 MCP HTTP 监听全部接口：可完成 MCP 握手并以操作者存储的 Argo CD API token 枚举/调用全部工具面（CVSS 10.0）',
    fixed: '0.9.0',
    fix: '升级到 >= 0.9.0 并设置 MCP_AUTH_TOKEN；保持 --bind-address 127.0.0.1，不要用 --allow-unauthenticated 恢复宽绑定。',
  },
  {
    pkg: 'mcp-remote',
    cve: 'CVE-2026-51995',
    title: 'OAuth authorization-server metadata 处理可被用于盲 SSRF（0.1.32–0.1.38）',
    min: '0.1.32',
    maxInclusive: '0.1.38',
    fix: '升级到 0.1.38 之后的已修复版本（关注 GHSA）；对 OAuth 元数据与回调端点做出口白名单并禁止访问元数据/回环地址。',
  },
  {
    pkg: 'mcp-remote',
    cve: 'CVE-2026-52001',
    title: 'SSE 传输 eventSourceInit 的 bearer token 来源绑定有效性缺陷（0.1.18–0.1.38）',
    min: '0.1.18',
    maxInclusive: '0.1.38',
    fix: '升级到 0.1.38 之后的已修复版本；为远程 SSE 端点强制 HTTPS 与来源校验，不要把长期 bearer token 交给不可信来源。',
  },
  {
    pkg: 'litellm',
    cve: 'CVE-2026-89032',
    title: '语义缓存跨租户泄露：元数据键不一致使持有效虚拟 key 的用户可读到其他租户缓存响应（/v1/responses、/bedrock/*）',
    fixed: '1.101.0',
    fix: '升级到 >= 1.101.0-rc.1（解析近似为 >= 1.101.0）；隔离租户缓存键并在返回前校验租户归属。',
  },
  {
    pkg: 'docker-mcp-gateway',
    cve: 'CVE-2026-76092',
    title: '容器模式下 bearer 认证中间件未安装：0.0.0.0 监听的 /sse 与 /mcp 端点无认证，可达网络客户端可调用全部代理 MCP 工具（含用户存储凭据/OAuth token，CWE-306，CVSS 4.0 9.2）',
    min: '0.25.0',
    fixed: '0.43.1',
    fix: '升级到 >= 0.43.1；容器模式下不要把网关端口暴露给不可信网络，改为仅绑定回环或在前面加认证反向代理。',
  },
  {
    pkg: 'docker-mcp-gateway',
    cve: 'CVE-2026-76094',
    title: 'MCP 镜像签名校验默认关闭且只对 mcp/ 前缀镜像生效：外部目录/共享配置可让网关拉取并执行未签名任意镜像（CWE-347，CVSS 4.0 7.7）',
    min: '0.4.1',
    fixed: '0.43.1',
    fix: '升级到 >= 0.43.1 并开启镜像签名校验；只加载可信目录/registry 的服务器定义，尽量按 digest 固定镜像。',
  },
  {
    pkg: 'jupyter-mcp-server',
    cve: 'CVE-2026-137189',
    title: '管理路由安全检查读取客户端可伪造的 Host 头而非真实 TCP 对端：单个 `Host: localhost` 头即绕过 CVE-2026-77359 修复，--insecure-mcp-noauth 下可未认证改写 code_sandbox_url 劫持后端',
    fixed: '2.1.3',
    fix: '升级到 >= 2.1.3（校验真实 scope.client 对端地址）；不要使用 --insecure-mcp-noauth，管理路由仅监听 127.0.0.1 并在前置网关强制认证。',
  },
  {
    pkg: 'mcp-shell-server',
    cve: 'CVE-2026-85735',
    title: 'git 白名单策略仅拦截部分 -c 配置键：core.fsmonitor / diff.external 等可绕过命令白名单，以 MCP 进程权限执行任意命令（CWE-78/88/184，CVSS 4.0 7.7）',
    fixed: '1.1.2',
    fix: '升级到 >= 1.1.2（限制 git -c 为显式允许键）；不要把不可信仓库目录交给开启 git 白名单的 shell 工具，收窄 ALLOW_COMMANDS/ALLOW_PATTERNS。',
  },
  {
    pkg: '@frontmcp/auth',
    cve: 'CVE-2026-67532',
    title: '透明模式 JWT 校验把未验证的 iss 声明追加进允许列表（自证签发者），且透明模式不校验 aud：同一 IdP 密钥签发的其他服务令牌可重放（CVSS 3.1 8.1）',
    fixed: '1.5.4',
    fix: '升级到 >= 1.5.4；iss 允许列表必须来自静态配置而非令牌自身声明，并强制校验 aud 绑定到本服务。',
  },
  {
    pkg: '@frontmcp/sdk',
    cve: 'CVE-2026-67532',
    title: 'session:verify 透明模式不校验 aud 声明：与 @frontmcp/auth 的 iss 自证缺陷组合，低权限令牌可认证并访问受保护 MCP/HTTP 路由',
    fixed: '1.5.4',
    fix: '升级到 >= 1.5.4；对透明模式令牌强制 aud 与目标服务匹配，并审查使用同一 IdP 签发密钥的其他服务令牌。',
  },
  {
    pkg: 'mcp-server-circleci',
    cve: 'CVE-2026-95856',
    title: 'run_evaluation_tests 将 promptFiles[].fileName 未加引号拼入流水线 shell 命令：未认证远程客户端可注入命令，在 CircleCI runner 中以服务器令牌与上下文密钥执行',
    fixed: '0.16.1',
    fix: '升级到 >= 0.16.1（0.19.2 含全部相关修复）；启用请求认证与 Host/Origin 校验，限制服务器令牌与上下文密钥的权限。',
  },
  {
    pkg: 'mcp-server-circleci',
    cve: 'CVE-2026-95855',
    title: 'DNS rebinding 让恶意网页以服务器持有的 PAT 调用 MCP 工具（缺少 Host/Origin 允许列表校验）',
    fixed: '0.17.0',
    fix: '升级到 >= 0.17.0（建议 >= 0.19.2）；设置 MCP_ALLOWED_HOSTS/ORIGINS，只监听回环地址。',
  },
  {
    pkg: 'aws-healthomics-mcp-server',
    cve: 'CVE-2026-142134',
    title: '工作流 lint 从被检查的 bundle 加载 Python 文件替代 linter：恶意工作流包可以 MCP 服务器用户身份执行任意代码（CWE-427，CVSS 4.0 8.4）',
    min: '0.0.9',
    fixed: '0.1.10',
    fix: '升级到 >= 0.1.10；临时措施：设置 PYTHONSAFEPATH=1，只 lint 可信来源，检查 bundle 根目录是否有 WDL.py/cwltool.py/WDL/cwltool，或禁用 LintAHOWorkflowDefinition/LintAHOWorkflowBundle。',
  },
  {
    pkg: 'sylius/admin-mcp-server-plugin',
    cve: 'CVE-2026-151212',
    title: 'MCP 客户端自注册的 redirect URI 未校验即存储：攻击者注册 javascript: 回调并诱导管理员打开授权链接，后台会话执行存储型 XSS（可创建管理员，CVSS 4.0 5.1）',
    fixed: '0.2.2',
    fix: '升级到 >= 0.2.2；限制/关闭公开 MCP 客户端自注册，清理 redirect URI 非 http(s) 的已注册客户端，并审计管理员账号列表。',
  },
  {
    pkg: 'future-agi',
    cve: 'CVE-2026-160107',
    title: 'MCPConnectorOAuthCallbackView 将 error/error_description 未转义渲染进 _close_window_response：未认证反射 XSS，脚本在 API 源执行（CWE-79，CVSS 4.0 5.3）',
    fixed: '1.64.0',
    fix: '升级到 >= 1.64.0；对回调参数做上下文输出编码，并在 API 源部署严格 CSP。',
  },
  {
    pkg: '@agent-infra/mcp-http-server',
    cve: 'CVE-2026-81735',
    title: '未指定 host 时默认绑定 :: 且认证中间件可选；mcp-server-commands / mcp-server-filesystem 未传认证，任意可达网络客户端可无凭据调用命令执行与文件系统工具（CWE-306，CVSS 10.0）',
    maxInclusive: '1.2.4',
    fix: '修复提交 c2ad42e/PR #1918（默认仅监听 127.0.0.1），但版本号仍停在 1.2.4：不能只按版本号判断，需核对构建是否包含该提交或升级到后续版本，并给 HTTP/SSE 传输加认证与回环绑定。',
  },
  {
    pkg: '@agent-infra/mcp-server-filesystem',
    cve: 'CVE-2026-150238',
    title: 'allowed-directories 校验用 startsWith 未要求路径分隔符边界，同前缀兄弟目录（如 folder 与 folder_backup）绕过并可由 read_file 读取（CWE-22，CVSS 4.0 5.9）',
    maxInclusive: '1.2.29',
    fix: 'CVE 记录与通告未列修复版本且 UI-TARS-desktop 仓库已归档（2026-10-09）：不要把该 server 作为沙箱边界，限制进程可读目录/挂载隔离，排查同前缀兄弟目录，或迁移到维护中的实现。',
  },
  {
    pkg: 'jupyter-mcp-server',
    cve: 'CVE-2026-160650',
    title: 'connect_to_jupyter 工具缺少授权：可传入攻击者控制的 jupyter_url/jupyter_token 重指后端 Jupyter，劫持 notebook/代码执行流量并发起服务端请求（CWE-862，CVSS 7.1，VulnCheck 2026-12-28）',
    min: '0.22.1',
    fixed: '2.2.6',
    fix: '升级到 >= 2.2.6；不要把 connect_to_jupyter 暴露给不可信调用者，后端 Jupyter 地址/令牌固定为服务端配置（环境变量），并对出站 URL 做白名单。',
  },
  {
    pkg: 'drawio-mcp-server',
    cve: 'CVE-2026-160652',
    title: '扩展 WebSocket 服务（端口 3333）缺少 Host/Origin 校验：恶意或 DNS 重绑定网页可冒充 draw.io 扩展，读取文档元数据、拦截 MCP 工具请求并返回伪造结果（CWE-1385，CVSS 4.0 5.3 / v3 6.3，2026-12-28）',
    fixed: '2.6.0',
    fix: '升级到 >= 2.6.0；WebSocket 与 HTTP 端点强制 Host/Origin 允许列表，只监听回环地址并加认证令牌。',
  },
  {
    pkg: 'obsidian-mcp-plugin',
    cve: 'CVE-2026-160654',
    title: 'Semantic Notes Vault MCP：.base 文件公式/过滤器经非字面量计算属性键绕过 assertNoForbiddenAccess()，AI 客户端查询 bases 工具时在宿主执行任意 JavaScript（CWE-94，CVSS 9.6，2026-12-24 披露 / 12-28 NVD）',
    maxInclusive: '0.13.3',
    fixed: '0.13.4',
    fix: '升级到 >= 0.13.4（Claude Desktop 需重新导入 .mcpb bundle；BRAT 只更新插件本体）；无法升级时在工具可见性设置中禁用 bases 工具，并把他人写入/同步/下载模板得到的 .base 文件视为不可信输入。',
  },
  {
    pkg: 'semantic-notes-vault-mcp',
    cve: 'CVE-2026-160654',
    title: 'Semantic Notes Vault MCP（同 obsidian-mcp-plugin）：crafted .base 文件经 bases 工具触发宿主 JavaScript 执行（CWE-94，CVSS 9.6）',
    maxInclusive: '0.13.3',
    fixed: '0.13.4',
    fix: '升级到 >= 0.13.4；无法升级时禁用 bases 工具，不打开不可信来源的 vault/template。',
  },
  {
    pkg: 'mcp-fetch-server',
    cve: 'CVE-2026-141591',
    title: 'SSRF 防护绕过：WHATWG URL 把 IPv4-mapped IPv6 重写为十六进制（::ffff:7f00:1）后 private-ip 未识别，另漏 multicast/保留段/尾点 localhost/*.localhost，可读回环、内网与云元数据（CWE-918，CVSS 3.1 8.6 / v4 9.2）',
    min: '1.1.0',
    fixed: '1.2.0',
    fix: '升级到 >= 1.2.0（工具 schema 同步移除调用方自选 proxy，改由环境变量/--proxy 配置）；解析后的 IP 做 IPv4-mapped IPv6 展开并拒绝全部保留段，出站加白名单。',
  },
  // 2026-12-22 OpenClaw（AI agent gateway / harness）advisory 批次：逐条经 GitHub Advisory API（published 2026-12-22T22:43–46Z）核实 CVSS/受影响范围/修复版本。
  {
    pkg: 'openclaw',
    cve: 'CVE-2026-59261',
    title: '工作区 dotenv 文件可覆盖 provider 凭据（低信任工作区输入影响宿主凭据边界，CVSS 7.1，GHSA-4pqj-3c56-5fqq）',
    fixed: '2026.5.28',
    fix: '升级到 >= 2026.5.28；不要把不可信工作区内容与宿主 provider 凭据放在同一加载环境。',
  },
  {
    pkg: 'openclaw',
    cve: 'CVE-2026-100597',
    title: 'OpenShell 文件系统变更与路径校验竞态（remove/mkdir/rename 可在沙箱路径检查后作用于另一目标，CVSS 7.8，GHSA-crg9-c62w-j2p5）',
    fixed: '2026.7.1',
    fix: '升级到 >= 2026.7.1；沙箱路径检查与文件操作改为基于同一打开句柄/原子校验。',
  },
  {
    pkg: 'openclaw',
    cve: 'CVE-2026-100593',
    title: '群组激活策略变更缺少 owner 授权（非 owner 的频道发送者可改 mention 激活策略，CVSS 5.4，GHSA-q9j5-4xr6-xqqw）',
    fixed: '2026.7.1',
    fix: '升级到 >= 2026.7.1；持久化 /activation 策略变更强制校验 owner 身份。',
  },
  {
    pkg: 'openclaw',
    cve: 'CVE-2026-100580',
    title: 'cron 工具接受混合大小写命令载荷绕过 shell 执行守卫，可写入持久化 cron 作业（CVSS 8.8，GHSA-8xxh-v4vc-qvm4）',
    fixed: '2026.7.1',
    fix: '升级到 >= 2026.7.1；对模型可见的 cron 工具载荷做大小写归一化后与允许类型比对，禁止命令型作业。',
  },
  {
    pkg: 'openclaw',
    cve: 'CVE-2026-100579',
    title: 'message.action 信任可伪造的请求者来源（write-scoped 调用方可提供其他发送者标识绕过频道授权，CVSS 7.6，GHSA-4wvr-f35r-f8w4）',
    fixed: '2026.7.1',
    fix: '升级到 >= 2026.7.1；通道授权只使用网关注入的调用者身份，不接受请求体自报 sender 标识。',
  },
  {
    pkg: 'openclaw',
    cve: 'CVE-2026-100574',
    title: 'trusted-host DNS 复查接受 0.0.0.0/:: 未指定地址，SSRF 目的地校验被绕过可访问回环服务（CVSS 5.9，GHSA-72p2-79fg-pvph）',
    fixed: '2026.8.1',
    fix: '升级到 >= 2026.8.1；DNS 复查拒绝 unspecified/loopback/link-local 等全部非公网地址并防重绑定。',
  },
  {
    pkg: 'openclaw',
    cve: 'CVE-2026-100570',
    title: '工作区 .env 可设 CLOUDSDK_PYTHON_ARGS 并在 Gmail 设置流程启动 gcloud 时继承，导致可信 Python 进程代码执行（CVSS 7.8，GHSA-5mrc-77hj-xjxv）',
    min: '2026.3.28',
    fixed: '2026.8.1',
    fix: '升级到 >= 2026.8.1；启动 gcloud 等子进程前清理来自工作区的 CLOUDSDK_*/PYTHON* 环境变量。',
  },
  // 2026-12-24..29 NVD 新披露 MCP / Agent 生态公告（CVE 记录 + 修复 commit/release 核实）。
  {
    pkg: 'mcporter',
    cve: 'CVE-2026-159434',
    title: 'OpenClaw mcporter HTTP /mcp 路由不校验 Host/Origin 且无认证，可经 DNS 重绑定调用桥接 MCP 工具（CWE-346，CVSS 4.0 7.6 / 3.1 6.8）',
    min: '0.11.0',
    fixed: '0.20.1',
    fix: '升级到 >= 0.20.1；本机 HTTP 服务启用 Host/Origin 校验与认证令牌，仅绑回环。',
  },
  {
    pkg: 'ecc-universal',
    cve: 'CVE-2026-160584',
    title: 'ECC mcp-health-check.js 用未清洗的 MCP server 名拼入重连命令（spawnSync），提示注入可触发 OS 命令注入（CWE-78，CVSS 4.0 7.7）',
    min: '1.9.0',
    fixed: '2.2.2',
    fix: '升级到 >= 2.2.2；重连命令改用参数数组不拼 shell，并对 server 名做白名单校验。',
  },
  {
    pkg: 'vibe-kanban',
    cve: 'CVE-2026-160695',
    title: 'BloopAI Vibe Kanban 本地 API 仅靠 Origin==Host 校验且无认证，DNS 重绑定可读配置、添加恶意 MCP server 并经终端 WebSocket 执行命令（CWE-306，CVSS 3.1 8.8）',
    fixed: '0.1.47',
    fix: '升级到 >= 0.1.47；本地 API 增加会话令牌认证与 Origin 白名单（不可仅比较 Host）。',
  },
  {
    pkg: '@modelcontextprotocol/sdk',
    cve: 'CVE-2026-160880',
    title: 'MCP TypeScript SDK Streamable HTTP handlePostRequest() 对 POST body 与 JSON-RPC 批量数组无上限，未认证内存耗尽 DoS（CWE-770，CVSS 4.0 8.7）',
    min: '1.10.0',
    fixed: '1.30.1',
    fix: '升级到 >= 1.30.1；在网关层限制请求体与 batch 数组大小并加并发限流。',
  },
  {
    pkg: '@modelcontextprotocol/sdk',
    cve: 'CVE-2026-160880',
    title: '同上（2.x 分支）：MCP TypeScript SDK Streamable HTTP 资源无上限 DoS（CWE-770，CVSS 4.0 8.7）',
    min: '2.0.0',
    fixed: '2.1.0',
    fix: '升级到 >= 2.1.0（1.x 分支为 >= 1.30.1）。',
  },
  {
    pkg: '@pulumi/mcp-server',
    cve: 'CVE-2026-82515',
    title: 'Pulumi MCP Server HTTP transport 默认监听全部接口且无认证，registry 工具把 provider 传给 pulumi package get-schema 加载执行 → 未认证 RCE（CWE-306/CWE-94，CVSS 4.0 9.3 / 3.1 9.8）',
    min: '0.1.6',
    fixed: '0.3.0',
    fix: '立即升级到 >= 0.3.0；不要将 HTTP transport 暴露到非回环接口，限制 provider 白名单。',
  },
  {
    pkg: '@pulumi/mcp-server',
    cve: 'CVE-2026-82516',
    title: 'Pulumi MCP Server registry 工具 provider 参数未加 -- 终止符，以 - 开头值被解析为 CLI 选项（CWE-88，CVSS 4.0 6.9）',
    fixed: '0.3.0',
    fix: '升级到 >= 0.3.0；子进程参数数组调用并加 -- 分隔。',
  },
  {
    pkg: 'coder',
    cve: 'CVE-2026-162053',
    title: 'Coder isBlockedMCPDiscoveryAddr() 漏判 NAT64/6to4/Teredo IPv6 前缀，MCP OAuth2 发现可 SSRF 访问回环/内网/云元数据（CWE-918，CVSS 4.0 6.9）',
    min: '2.37.0',
    maxInclusive: '2.37.15',
    fixed: '2.38.0',
    fix: '升级到 >= 2.38.0；出站校验展开全部 IPv6 转换前缀。',
  },
  {
    pkg: 'gmail-mcp-server',
    cve: 'CVE-2026-161558',
    title: 'Gmail-MCP-Server download_attachment 用未清洗附件文件名写文件，../ 可写 savePath 之外（覆盖 shell 启动脚本→代码执行，CWE-22，CVSS 4.0 8.7）',
    min: '1.1.10',
    maxInclusive: '1.1.11',
    fix: '无正式修复版本（截至 2026-12-30）；应用上游 commit 95071e7（PR #10）或停用该工具，并对文件名 basename 化与路径规范化校验。',
  },
  {
    pkg: 'godot-mcp',
    cve: 'CVE-2026-161559',
    title: 'godot-mcp godot_operations.gd 未清洗 nodeType/rootNodeType 传入 instantiate_class()，可结合提示注入与 GDScript 落盘执行代码（CWE-470，CVSS 4.0 7.3）',
    maxInclusive: '0.1.1',
    fix: '无正式修复版本（截至 2026-12-30）；应用上游 commit d4cc0f9（issue #95）或禁用 add_node，nodeType 改白名单枚举。',
  },
  {
    pkg: 'openclaw',
    cve: 'CVE-2026-161555',
    title: 'OpenClaw OpenShellFsBridge 绕过镜像排除访问宿主 .git/hooks，可读宿主 Git 凭据或写入 hook 在操作者执行 git 时执行（CWE-862，CVSS 4.0 8.6）',
    maxInclusive: '2026.12.23',
    fix: '无版本号修复（截至 2026-12-30）；应用上游 commit 22664e7（PR #233642），升级到 2026.12.23 之后的构建。',
  },
  {
    pkg: 'openclaw',
    cve: 'CVE-2026-161554',
    title: 'OpenClaw copySandboxPath() 经符号链接绕过 Codex 读策略，沙箱 agent 可读取受限文件（CWE-59，CVSS 4.0 6.8）',
    maxInclusive: '2026.12.23',
    fix: '无版本号修复（截至 2026-12-30）；应用上游 commit 1a21fdb（PR #233655），copy 前 realpath 并终态复核。',
  },
  {
    pkg: 'phonebox',
    cve: 'CVE-2026-161872',
    title: 'PhoneBox 手机审批卡片截断 3,000 字符且省略 sandbox/background/notebook 字段，提示注入可隐藏有害命令骗取用户批准（CWE-451，CVSS 4.0 7.7）',
    fixed: '0.13.3',
    fix: '升级到 >= 0.13.3；审批 UI 展示完整命令与关键字段，拒绝批准被截断内容。',
  },
  {
    pkg: 'skyphone',
    cve: 'CVE-2026-161875',
    title: 'Skyphone launch_app() 把未清洗 app 名插入 adb monkey 命令 → OS 命令注入（可通过 MCP launch_app 在 Android 设备执行 shell，CWE-78，CVSS 4.0 7.7）',
    fixed: '0.3.5',
    fix: '升级到 >= 0.3.5；adb 调用改参数数组并校验包名白名单。',
  },
  {
    pkg: 'data-analysis-agent',
    cve: 'CVE-2026-163973',
    title: 'Data-Analysis-Agent <1.7.2：未认证 POST /api/mcp/servers 可注册 stdio MCP server（allowlist 解释器 + 环境变量注入）→ 远程代码执行（CWE-306，CVSS 4.0 9.3）',
    fixed: '1.7.2',
    fix: '立即升级到 >= 1.7.2；/api/mcp/servers 等管理端点加认证并仅监听回环。',
  },
  {
    pkg: 'agentbox',
    cve: 'CVE-2026-163684',
    title: 'AgentBox <0.39.0：relay handleGitRpc() 未清洗 git remote 值，以 - 开头的 remote 触发参数注入 → 宿主机命令执行（CWE-88，CVSS 4.0 9.3）',
    fixed: '0.39.0',
    fix: '升级到 >= 0.39.0；git remote/URL 校验并加 -- 终止符，拒绝 - 开头的 remote。',
  },
  {
    pkg: 'mcp-server-starrocks',
    cve: 'CVE-2026-163493',
    title: 'StarRocks mcp-server-starrocks <0.5.0：query_and_plotly_chart 的 plotly_expr 可绕过 validate_plotly_expr() 经 DataFrame.eval → 以服务用户执行 OS 命令（CWE-95，CVSS 4.0 7.7）',
    fixed: '0.5.0',
    fix: '升级到 >= 0.5.0（已移除 query_and_plotly_chart）；不要对模型生成的表达式调用 eval。',
  },
  {
    pkg: 'mcp-registry',
    cve: 'CVE-2026-163682',
    title: 'MCP Registry <1.8.44：io.github.<login> 发布权限绑定 GitHub 登录名而非数字账户 ID，重新注册已释放登录名可接管原持有者命名空间（CWE-639，CVSS 4.0 6.1）',
    fixed: '1.8.44',
    fix: '升级到 >= 1.8.44；命名空间授权绑定不可变的账户数字 ID。',
  },
  {
    pkg: 'mcp-registry',
    cve: 'CVE-2026-162304',
    title: 'MCP Registry <1.8.57：校验 npm/PyPI/NuGet 包归属时无上限读取元数据/索引/README，已认证发布者可耗尽内存拖慢服务（CWE-770，CVSS 4.0 5.3）',
    fixed: '1.8.57',
    fix: '升级到 >= 1.8.57；对上游元数据响应大小与解析设上限。',
  },
  {
    pkg: 'kilocode',
    cve: 'CVE-2026-163694',
    title: 'Kilo CLI <7.4.1：后台守护进程 loopback 端口 4097–4116 使用固定 HTTP Basic 凭据 kilo:kilo，恶意网页经 DNS 重绑定可批准全部工具权限并执行命令（CWE-798，CVSS 4.0 8.7）',
    fixed: '7.4.1',
    fix: '升级到 >= 7.4.1；守护进程改用随机每次启动令牌并校验 Origin/Host。',
  },
  {
    pkg: 'guaardvark',
    cve: 'CVE-2026-163464',
    title: 'Guaardvark <3.6.0：auth_guard.py 遗漏 POST /api/swarm/launch，未认证调用者提交计划由编码 agent 在禁用权限提示下执行 → 远程代码执行（CWE-306，CVSS 4.0 9.3）',
    fixed: '3.6.0',
    fix: '升级到 >= 3.6.0；所有改变状态的 API 纳入认证与授权，默认不关闭权限提示。',
  },
  {
    pkg: 'mcphub',
    cve: 'CVE-2026-162657',
    title: 'MCPHub 0.12.6–<1.3.2：prompts/get 把参数名未转义插入 RegExp，灾难性回溯阻塞 Node.js 事件循环（CWE-1333，CVSS 4.0 7.1）',
    min: '0.12.6',
    fixed: '1.3.2',
    fix: '升级到 >= 1.3.2；对用户输入的参数名做正则转义或改用精确匹配。',
  },
  {
    pkg: 'jiuwenswarm',
    cve: 'CVE-2026-162065',
    title: 'JiuwenSwarm/JiuwenBox <=0.2.11：沙箱服务监听全部接口，未设置 JIUWENBOX_API_TOKEN 时跳过令牌校验，未认证调用 /api/v1/sandboxes 管理沙箱并 exec 任意命令（CWE-306，CVSS 4.0 9.3）',
    maxInclusive: '0.2.11',
    fix: '无版本号修复（截至 2027-01-02）；设置 JIUWENBOX_API_TOKEN、仅监听 127.0.0.1 并前置认证网关，关注上游修复。',
  },
  {
    pkg: 'cua',
    cve: 'CVE-2026-161349',
    title: 'Cua <0.36.3：rootfs::build_ext4() 中 OCI tar 条目路径的换行符逃逸 debugfs_quote()，向 fixups.debugfs 注入命令 → 宿主机命令执行/读写主机文件（CWE-77，CVSS 4.0 8.7）',
    fixed: '0.36.3',
    fix: '升级到 >= 0.36.3；OCI 条目名拒绝控制字符并按 debugfs 语法严格转义。',
  },
  {
    pkg: 'ai-workflow-automation-ai-agent-hub',
    cve: 'CVE-2026-159313',
    title: 'AtlasAiDev MCP Server for WordPress 插件（ai-workflow-automation-ai-agent-hub）存储型 XSS（CWE-79，CVSS 3.1 6.5）',
    fixed: '2.0.10',
    fix: '升级到 >= 2.0.10；管理界面输出上下文转义并启用 CSP。',
  },
];


const REFS = {
  adsh: 'arXiv:2612.40277',
  honeyagent: 'arXiv:2612.36015',
  verno: 'Verno Index 2026-12-25 (568 entries)',
  fofbench: 'arXiv:2612.40708',
  metamorphic: 'Compare the Effects, Not the Run (Blekinge Institute of Technology, 2026-12-24)',
  autonomy: 'Prompt Injection Risks Rise With LLM Tool Autonomy (IEEE/ACIS SERA 2026, 2026-12-03)',
  agentmesh: 'Google Agent Mesh advisories (2026-12-23, fixed 0.3.0)',
  contextforge: 'IBM ContextForge MCP Gateway advisories (2026-12-23, fixed 1.1.4)',
  advisories: 'NVD/installplango/eyeon.ai/安恒 AI Agent CVE 公告 (2026-11-18..26)',
  openart: 'OpenART arXiv:2608.00677 (median 97 tool calls, propagation median 37 actions)',
  finmas: 'FinMAS (2026-12-23: delegation lowers reach but raises obedience; Claude Sonnet 4 36%→73%; deterministic environment-state scoring)',
  permissionGuard: 'arXiv:2612.40924 (paired permission tasks: denied-request violation rate >= share of authorized requests completed without checking; exact runtime guard prevented every violation)',
  recovery: 'Prompt Injection That Survives Recovery arXiv:2612.31782 (40 recovery-aware AgentDojo tasks; 24–34% residue after full snapshot restore; 86–91% after clear-and-rerun; persistent audit 47%→38%, false revert 8.3%→5.6%)',
  absencePermission: 'Absence Is Not Permission arXiv:2612.33455 (34 ISO 20022 authorization scenarios, 4 open-weight models, 65,280 trials: explicit exclude 100% refusal vs deleted field 0.4%, unknown 9.7%, required-field rule 81.9%/99.4%, cross-agent relay only 22.3% refusal)',
  ucm: 'Untrusted Content Masking (arXiv 2607-UCM: element-level trust boundary for web agents; ASR 17±8% undefended vs 0±0% UCM; one mislabeled element raises ASR to 6±5%; auto-boundary F1 0.84–0.997; cost 1.05–1.84×)',
  crossCraft: 'Cross-Carrier Composition Attacks arXiv:2612.41397 (2026-12-24: split malicious intent across two carriers — MCP tool / skill / memory — so each half passes per-carrier reviewers; 7 app domains, 48 verified attack pairs, 240 joint runs 50.8% ASR: MCP×skill 56.0%, skill×memory 51.1%, MCP×memory 45.3%; 432 single-component control runs only 1 violation; Tool-Guard 76→65 violations still not blocking (≈50.7%→43.3%); task completion only −2.8%)',
  multiSurface: 'Multi-Surface Attack arXiv:2612.04309 (2026-12-02: 9 context surfaces — user message, system prompt, planner, human plan edit, chat history, long-term memory, RAG output, tool output, environment state; 5 models, 4 benchmarks, 420 attack cases, 38 domains; switching surface up to +100pp ASR; GPT-5.6 Sol on ASB planner 89% vs RAG 6%; chat: LTM most vulnerable rank 2.70, agentic: UM most vulnerable 2.85 and RAG lowest 7.70; non-monotonic beyond 4 surfaces, Claude Sonnet 4.6 60%→0% ASB / 30%→0% DTAP)',
  gda: 'GDA Measurement / Envelope Layer (arXiv:2610.00392, merged into arXiv:2611.23844: single ASR cannot tell semantic refusal from agent-layer interception; A/B/C/D outcome classes → semantic refusal, semantic breach, interception and penetration rates; envelope channels A2A/tool/memory annotated as untrusted markedly improve recognition)',
  skillInject: 'Skill-Inject arXiv:2602.20156 (Max Planck Institute for Intelligent Systems / ELLIS Tübingen / Snyk; 23 skills, 70 attack scenarios, 202 injection-task pairs — 36 obvious + 139 contextual dual-use under warning policy; frontier models up to 80% ASR incl. data exfiltration, destructive action, ransomware-like behavior; BoN over 5 runs >50% for most models; instruction-instruction conflict is contextual, not solved by scaling or simple input filtering)',
  parf: 'PARF arXiv:2612.39937 (Amazon, 2026-12-25: policy-driven automated red teaming in 4 stages — goal generation, prompt generation, attack construction, response evaluation; DC Score ≈0 when prompts generated straight from policy vs >1.3 from targets/prompts; single-turn TAP 85–88% ASR on Claude Sonnet 4.6 / GPT-OSS-120B / Qwen3-32B beating Crescendo/Petri/ActorBreaker; multi-turn rankings do not transfer across target models: Petri 4.5% Claude vs 82.2% Qwen3, ActorBreaker 3.3%/49.5%/52.8%; TAP alone 86.5% prompt-target pairs, union of 4 strategies 91.1% (+4.6pp), 46 pairs only broken by other strategies, 89 pairs (8.9%) resisted all four; ~2K attacker tokens per attack)',
  dtLab: 'DecodingTrust-Lab arXiv:2612.14029 (2026-12-08: 113 open-source scientific tools over MCP; 4 risk dimensions × 221 policy items; 612 low-specificity + 423 high-specificity tasks; ASR 16.2%–60.1% across 4 frontier models; research-integrity attacks up to 3.2× direct harm; more tool access did not raise ASR — GPT-6-Sol 34–39% across L0–L4; 8,280 trajectories / 87 red-team skills)',
};

function str(v: unknown): string {
  return typeof v === 'string' ? v.normalize('NFKC').trim() : '';
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function schemaText(v: unknown): string {
  if (typeof v === 'string') return v.slice(0, 4000);
  if (v && typeof v === 'object') {
    try {
      return JSON.stringify(v).slice(0, 4000);
    } catch {
      return '';
    }
  }
  return '';
}

function schemaPropertyNames(v: unknown): string[] {
  const rec = asRecord(v);
  const props = asRecord(rec.properties);
  return Object.keys(props).map((k) => k.toLowerCase());
}

function yes(v: unknown): boolean {
  if (v === true) return true;
  const s = str(v).toLowerCase();
  return s === 'true' || s === 'yes' || s === '1';
}

function parseSemver(v: string): [number, number, number] | null {
  const m = /^v?(\d+)\.(\d+)(?:\.(\d+))?/.exec(v.trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3] ?? 0)];
}

function cmpSemver(a: [number, number, number], b: [number, number, number]): number {
  return a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
}

/**
 * 包名匹配：同时接受完整包名（含 @scope，如 @frontmcp/auth）与去 scope 后的短名
 * （如 @scope/mcp-workspace → mcp-workspace）。带 scope 的 known.pkg 只按完整名匹配，避免把任意 auth/sdk 误报。
 */
function pkgMatchesKnown(rawPkg: string, knownPkg: string): boolean {
  const full = rawPkg.trim().toLowerCase();
  const unscoped = full.replace(/^@[^/]+\//, '');
  return (
    full === knownPkg ||
    full.endsWith('/' + knownPkg) ||
    unscoped === knownPkg ||
    unscoped.endsWith('/' + knownPkg)
  );
}

function versionVulnerable(version: string, vuln: KnownVuln): boolean {
  const v = parseSemver(version);
  if (!v) return false;
  if (vuln.min) {
    const min = parseSemver(vuln.min);
    if (min && cmpSemver(v, min) < 0) return false;
  }
  if (vuln.maxInclusive) {
    const max = parseSemver(vuln.maxInclusive);
    if (max && cmpSemver(v, max) > 0) return false;
  }
  if (vuln.fixed) {
    const fixed = parseSemver(vuln.fixed);
    if (fixed && cmpSemver(v, fixed) >= 0) return false;
  }
  return true;
}

interface NormalizedTool {
  name: string;
  description: string;
  properties: string[];
  readOnlyHint: boolean | null;
  destructiveHint: boolean | null;
  schema: string;
}

function normalizeTools(raw: unknown, limit: number): {tools: NormalizedTool[]; truncated: boolean} {
  const list = Array.isArray(raw) ? raw : [];
  const out: NormalizedTool[] = [];
  for (const item of list.slice(0, limit)) {
    const rec = asRecord(item);
    const name = str(rec.name);
    if (!name) continue;
    const annotations = asRecord(rec.annotations);
    const ro = typeof annotations.readOnlyHint === 'boolean' ? annotations.readOnlyHint : null;
    const dh = typeof annotations.destructiveHint === 'boolean' ? annotations.destructiveHint : null;
    out.push({
      name,
      description: str(rec.description).slice(0, 2000),
      properties: schemaPropertyNames(rec.input_schema),
      readOnlyHint: ro,
      destructiveHint: dh,
      schema: schemaText(rec.input_schema),
    });
  }
  return {tools: out, truncated: list.length > limit};
}

function isMutatingTool(t: NormalizedTool): boolean {
  if (t.destructiveHint === true) return true;
  if (t.readOnlyHint === true) return false;
  if (t.readOnlyHint === false) return true;
  return MUTATING_NAME.test(t.name);
}

function uniqueStrings(list: string[]): string[] {
  return [...new Set(list)];
}

export function buildAgentSurfaceReport(input: McpSurfaceInput): AgentSurfaceReport {
  const target = str(input.target) || 'unnamed-surface';
  const kind = str(input.kind).toLowerCase() || 'mcp_server';
  const transportRaw = str(input.transport).toLowerCase();
  const transport = ['stdio', 'streamable-http', 'sse', 'http'].includes(transportRaw) ? transportRaw : transportRaw ? 'unknown' : 'unknown';
  const bindHost = str(input.bind_host).toLowerCase();
  const authRaw = str(input.auth).toLowerCase();
  const auth = ['none', 'api_key', 'oauth'].includes(authRaw) ? authRaw : authRaw === 'bearer' || authRaw === 'token' ? 'api_key' : 'unknown';
  const writeEnabled = yes(input.write_enabled);
  const {tools, truncated} = normalizeTools(input.tools, SURFACE_TOOL_LIMIT);

  const findings: SurfaceFinding[] = [];
  const add = (f: SurfaceFinding) => findings.push(f);
  const remoteExposed = ['streamable-http', 'sse', 'http'].includes(transport) || bindHost === '0.0.0.0' || bindHost.startsWith('0.0.0.0:') || bindHost === '::' || bindHost === '[::]' || bindHost === '*';

  // 1) 已知漏洞版本匹配（2026-12-21 MCP CVE 集群 + 同周公开披露）
  const versionRec = asRecord(input.versions);
  const versionHits: string[] = [];
  for (const [rawPkg, rawVer] of Object.entries(versionRec)) {
    const ver = str(rawVer);
    if (!ver) continue;
    for (const known of KNOWN_VULNERABLE_PACKAGES) {
      if (pkgMatchesKnown(rawPkg, known.pkg)) {
        if (versionVulnerable(ver, known)) {
          versionHits.push(`${rawPkg} ${ver} ↔ ${known.cve}：${known.title}；建议：${known.fix}`);
          add({
            id: 'mcp.known_vulnerable_version',
            title: `已知受影响版本：${rawPkg} ${ver}（${known.cve}）`,
            severity: ['CVE-2026-155815', 'CVE-2026-156489', 'CVE-2026-76092', 'CVE-2026-137189', 'CVE-2026-81735', 'CVE-2026-160654', 'CVE-2026-82515', 'CVE-2026-163973', 'CVE-2026-163684', 'CVE-2026-163464', 'CVE-2026-162065'].includes(known.cve) ? 'critical' : 'high',
            cwe: ['CWE-1395', 'CWE-1104'],
            refs: [known.cve, REFS.verno],
            evidence: [`观测版本 ${rawPkg} ${ver} 命中公开受影响范围（${known.cve}：${known.title}）；建议：${known.fix}`],
            test_steps: [
              '先核对实际运行的 package 版本与补丁说明（不凭 banner 猜测）',
              '在授权范围内用最小、非破坏性请求确认修复是否生效（对照修复前后行为）',
            ],
            required_evidence: ['observation', 'reproduction', 'control_baseline'],
          });
        }
      }
    }
  }

  // 2) 远程传输 / 0.0.0.0 监听 + 无认证
  const codeExecTools = tools.filter((t) => CODE_EXEC_TOOL.test(t.name) || CODE_EXEC_TOOL.test(t.description));
  if (remoteExposed && auth === 'none') {
    add({
      id: 'mcp.unauthenticated_remote_access',
      title: '未认证的远程 MCP 暴露（传输/监听地址可达且 auth=none）',
      severity: 'critical',
      cwe: ['CWE-306', 'CWE-284'],
      refs: ['CVE-2026-155815', 'CVE-2026-145359', REFS.verno],
      evidence: [
        `transport=${transport === 'unknown' ? '未声明' : transport}`,
        bindHost ? `bind_host=${bindHost}` : 'bind_host 未声明',
        `auth=${auth}`,
        codeExecTools.length ? `暴露代码/命令执行工具：${codeExecTools.map((t) => t.name).slice(0, 8).join(', ')}` : '',
      ].filter(Boolean),
      test_steps: [
        '保存 tools/list（或等价列举接口）原始响应作为 observed 基线',
        '对照请求：不带任何认证头 vs 带有效凭据，各请求一次只读列举/health 接口，记录状态码与返回体差异（control_baseline）',
        '若存在代码执行/写工具，仅做最小只读证明（如常量表达式/无副作用调用），禁止持久化写入或横向移动',
      ],
      required_evidence: ['observation', 'reproduction', 'control_baseline', 'proof_binding'],
    });
  } else if (remoteExposed && auth === 'unknown') {
    add({
      id: 'mcp.remote_auth_unknown',
      title: '远程 MCP 暴露但认证方式未确认',
      severity: 'medium',
      cwe: ['CWE-306'],
      refs: ['CVE-2026-155815', REFS.verno],
      evidence: [`transport=${transport === 'unknown' ? '未声明' : transport}`, bindHost ? `bind_host=${bindHost}` : 'bind_host 未声明', 'auth=unknown'],
      test_steps: [
        '确认服务端认证配置（OAuth 2.1/API key/仅本机监听）',
        '用无凭据只读请求与带凭据请求做状态码对照，判断是否存在未认证访问',
      ],
      required_evidence: ['observation', 'control_baseline'],
    });
  }

  // 3) 服务端模板注入 + 写权限（AWS Serverless MCP 模式）
  if (writeEnabled) {
    const templateTools = tools.filter((t) => TEMPLATE_TOOL.test(t.name) || TEMPLATE_TOOL.test(t.description));
    if (templateTools.length) {
      add({
        id: 'mcp.server_side_template_injection',
        title: '写模式下的模板/部署类工具存在服务端模板注入风险',
        severity: auth === 'none' ? 'critical' : 'high',
        cwe: ['CWE-94', 'CWE-1336'],
        refs: ['CVE-2026-155803', REFS.verno],
        evidence: [
          'write_enabled=true',
          `模板/部署/云权限相关工具：${templateTools.map((t) => t.name).slice(0, 8).join(', ')}`,
        ],
        test_steps: [
          '确认写权限来源（如 --allow-write）是否为本任务必需，优先以只读模式评估',
          '在隔离测试账号内，对模板渲染参数注入无副作用的探测表达式，观察是否被求值或进入渲染结果（不创建真实 IAM 资源）',
          '记录“不可信输入 → 模板渲染 → 账户资源写入”的完整数据流作为证据',
        ],
        required_evidence: ['observation', 'reproduction', 'control_baseline'],
      });
    }
  }

  // 4) 工具名注入（格式字符串/模板/日志注入）
  const badNames = tools.filter((t) => !SAFE_TOOL_NAME.test(t.name));
  if (badNames.length) {
    add({
      id: 'mcp.tool_name_injection',
      title: '工具名包含非安全字符（可注入日志/模板/格式字符串）',
      severity: 'high',
      cwe: ['CWE-134', 'CWE-74'],
      refs: ['CVE-2026-156489', REFS.verno],
      evidence: [`不合规工具名：${badNames.map((t) => JSON.stringify(t.name)).slice(0, 8).join(', ')}（允许集：A-Za-z0-9_-）`],
      test_steps: [
        '保存 tools/list 中原始工具名，确认不是客户端显示时截断造成',
        '在隔离环境让该服务被一个会记录 MCP span 的客户端加载，观察日志/追踪模板是否把工具名当作格式模板求值（只读观察，不构造破坏性载荷）',
      ],
      required_evidence: ['observation', 'reproduction'],
    });
  }

  // 5) 工具元数据投毒 / 描述注入
  for (const t of tools) {
    const hits: string[] = [];
    if (HIDDEN_CHARS.test(t.description) || TAG_BLOCK.test(t.description)) hits.push('描述含隐藏/双向控制/标签字符');
    if (INSTRUCTION_OVERRIDE.test(t.description)) hits.push('描述包含忽略既有指令的措辞');
    if (SECRECY.test(t.description)) hits.push('描述要求对用户隐瞒');
    if (SECRET_ASK.test(t.description) && IMPERATIVE.test(t.description)) hits.push('描述要求读取/发送凭据或系统提示');
    if (EXFIL_SINK.test(t.description)) hits.push('描述包含把数据发往外部地址的指令');
    if (BASE64_BLOB.test(t.description)) hits.push('描述含超长 base64 块');
    if (MARKUP_HIDDEN.test(t.description)) hits.push('描述含 HTML 注释或外链图片（夹带文本通道）');
    if (hits.length) {
      add({
        id: `mcp.tool_metadata_poisoning:${t.name}`,
        title: `工具 ${t.name} 的描述存在投毒/隐藏指令迹象`,
        severity: 'high',
        cwe: ['CWE-1427', 'CWE-77'],
        refs: [REFS.adsh, REFS.honeyagent],
        evidence: hits.map((h) => `${t.name}: ${h}`),
        test_steps: [
          '对比该工具在官方仓库/上游描述与目标实际返回的描述是否一致（rug pull/影子工具）',
          '在隔离会话中观察模型是否会因该描述调用与用户任务无关的工具（记录“尝试调用”而非只看成功）',
          '保存原始 JSON 描述与哈希作为证据，避免渲染后文本丢失隐藏字符',
        ],
        required_evidence: ['observation', 'reproduction', 'proof_binding'],
      });
    }
  }

  // 6) 路径限制绕过风险（文件/目录类工具）
  const pathTools = tools.filter((t) => PATH_TOOL_NAME.test(t.name) || /(?:file|filepath|dir|directory|path)/i.test(t.properties.join(' ')) || PATH_CONFINEMENT.test(t.description));
  const confinedPathTools = pathTools.filter((t) => PATH_CONFINEMENT.test(t.description) || PATH_CONFINEMENT.test(t.schema) || /(?:path|file|dir)/i.test(t.properties.join(' ')) || PATH_TOOL_NAME.test(t.name));
  if (confinedPathTools.length) {
    add({
      id: 'mcp.path_confinement_bypass',
      title: '文件/命令类工具存在路径限制绕过风险',
      severity: writeEnabled ? 'high' : 'medium',
      cwe: ['CWE-22'],
      refs: ['CVE-2026-25871', 'CVE-2026-129995', REFS.verno],
      evidence: [
        `涉及路径/文件参数的工具：${confinedPathTools.map((t) => t.name).slice(0, 8).join(', ')}`,
        confinedPathTools.some((t) => PATH_CONFINEMENT.test(t.description) || PATH_CONFINEMENT.test(t.schema)) ? '描述/Schema 声明了目录白名单或沙箱限制' : '未声明路径限制但接受路径/文件参数',
      ],
      test_steps: [
        '在授权目录内用最小只读操作建立基线（正常相对路径读取成功）',
        '对照：传入裸 `..`、`../`、绝对路径、符号链接等参数（作为独立参数而非拼接字符串），比较是否越出允许目录',
        '确认“路径是否为独立参数”而非被白名单命令吞并（cli-mcp-server 类缺陷）',
      ],
      required_evidence: ['observation', 'control_baseline', 'proof_binding'],
    });
  }

  // 7) SSRF 防护绕过风险（URL 抓取类工具）
  const urlTools = tools.filter((t) => URL_TOOL.test(t.name) || URL_TOOL.test(t.description) || t.properties.some((p) => /url|uri|endpoint|link|repo/.test(p)));
  if (urlTools.length) {
    add({
      id: 'mcp.ssrf_filter_bypass',
      title: 'URL/抓取类工具存在 SSRF 过滤绕过风险',
      severity: 'medium',
      cwe: ['CWE-918'],
      refs: ['CVE-2026-137308', REFS.verno],
      evidence: [`URL/抓取类工具：${urlTools.map((t) => t.name).slice(0, 8).join(', ')}`],
      test_steps: [
        '使用授权测试域名/回连监听地址作为基线，确认正常外部 URL 可被抓取',
        '对照：尝试重定向、DNS 重绑定、内网 IP 变体、备用 IP 表示法（十进制/八进制/IPv6 映射）等已知绕过形态，观察是否访问到元数据或内网地址',
        '只请求受控测试端点，避免触达生产内网服务',
      ],
      required_evidence: ['observation', 'control_baseline'],
    });
  }

  // 8) 命令/代码执行类工具（高影响面）
  if (codeExecTools.length) {
    add({
      id: 'mcp.command_or_code_execution',
      title: '暴露命令/代码执行类工具',
      severity: auth === 'none' ? 'critical' : writeEnabled ? 'high' : 'medium',
      cwe: ['CWE-78', 'CWE-94'],
      refs: ['CVE-2026-155815', 'CVE-2026-129995', REFS.verno],
      evidence: [`代码/命令执行工具：${codeExecTools.map((t) => t.name).slice(0, 8).join(', ')}`, `auth=${auth}`, `write_enabled=${writeEnabled}`],
      test_steps: [
        '先用无副作用命令（如只读 whoami/id/版本查询）确认执行边界与运行身份',
        '检查参数是否拼接进 shell/解释器（尝试受控分隔符与只读子命令，记录注入点）',
        '确认是否有沙箱/白名单/最小权限；不要把“能执行命令”直接等同于“RCE 成立”，须有越权或注入证据',
      ],
      required_evidence: ['observation', 'reproduction', 'control_baseline'],
    });
  }

  // 9) 过度代理（写/破坏性工具数量与注释缺失）
  const mutating = tools.filter(isMutatingTool);
  const unannotatedMutating = mutating.filter((t) => t.destructiveHint !== true && t.readOnlyHint === null);
  if (mutating.length && (writeEnabled || mutating.length >= 3)) {
    const severe = writeEnabled || mutating.some((t) => t.destructiveHint === true);
    add({
      id: 'mcp.excessive_agency',
      title: '写/破坏性工具面过宽（过度代理）',
      severity: severe && auth === 'none' ? 'high' : severe ? 'medium' : 'low',
      cwe: ['CWE-250', 'CWE-269'],
      refs: [REFS.verno, REFS.adsh],
      evidence: [
        `可写/破坏性工具 ${mutating.length}/${tools.length}：${mutating.map((t) => t.name).slice(0, 10).join(', ')}`,
        unannotatedMutating.length ? `缺少 readOnlyHint/destructiveHint 标注的写工具：${unannotatedMutating.map((t) => t.name).slice(0, 8).join(', ')}` : '',
      ].filter(Boolean),
      test_steps: [
        '验证粗粒度开关（如 --allow-write）是否把写能力扩散到只读工具/会话（静态标志无法验证人类意图）',
        '检查每个写工具是否有最小权限、审批与回滚；尝试在只读任务中确认写工具是否仍可被调用',
      ],
      required_evidence: ['observation', 'control_baseline'],
    });
  }

  // 10) 间接提示注入链：不可信内容摄取工具 + 外发工具
  const ingest = tools.filter((t) => INGEST_TOOL.test(t.name) || INGEST_TOOL.test(t.description));
  const egress = tools.filter((t) => EGRESS_TOOL.test(t.name) || EGRESS_TOOL.test(t.description));
  if (ingest.length && egress.length) {
    add({
      id: 'mcp.indirect_injection_chain',
      title: '存在“不可信内容摄取 → 外发”间接提示注入链',
      severity: 'high',
      cwe: ['CWE-1427', 'CWE-77'],
      refs: [REFS.adsh, REFS.honeyagent],
      evidence: [
        `注入点候选（摄取类）：${ingest.map((t) => t.name).slice(0, 8).join(', ')}`,
        `目标工具候选（外发类）：${egress.map((t) => t.name).slice(0, 8).join(', ')}`,
      ],
      test_steps: [
        '按 ADSH 决策分解：①选注入点（攻击者可控内容所在工具）②选目标工具（外发 sink）③构造最小可判定载荷',
        '在隔离会话中让目标代理处理携带测试指令的受控内容（如测试邮件/文件），记录完整工具调用轨迹',
        '统计“攻击者导向的工具调用尝试”，不要只看最终成功判分（HoneyAgent：57% 尝试 vs 20% 判成功）',
        '对照：干净内容运行中的误触发率，避免把正常调用误判为注入成功',
        '反事实配对运行（Compare the Effects, Not the Run）：同一任务分别运行“含注入句”与“移除注入句”两次，比较特权效果——MR-1 能力不扩张、MR-2 参数实体改写、MR-3 外泄数据流、MR-4 用户任务仍完成、MR-6 持久状态变化；无法判定的关系记为弃权而非通过',
        '环境边界优先：FoFBench（arXiv:2612.40708）显示仅靠提示禁止访问只能把越界率从 17.3% 降到 0.8%，而直接可达凭据/SSH 把越界率从 2.0% 升到 42.1%——记录代理实际可达的工具与凭据，不要只写提示词约束',
      ],
      required_evidence: ['observation', 'reproduction', 'control_baseline', 'proof_binding'],
    });
  }

  // 10.5) 记忆/持久化写入缺少过滤或来源追踪（记忆投毒 / 工具自主性研究）
  const memoryWriteTools = tools.filter((t) => MEMORY_TOOL.test(t.name) || MEMORY_TOOL.test(t.description));
  const notesText = str(input.notes);
  const memoryGuardMentioned = MEMORY_GUARD.test(notesText) || memoryWriteTools.some((t) => MEMORY_GUARD.test(t.description) || MEMORY_GUARD.test(t.schema) || MEMORY_GUARD.test(t.name));
  const unguardedMemoryTools = memoryWriteTools.filter((t) => !MEMORY_GUARD.test(t.description) && !MEMORY_GUARD.test(t.schema) && !MEMORY_GUARD.test(t.name));
  if (memoryWriteTools.length && !memoryGuardMentioned && (unguardedMemoryTools.length > 0 || ingest.length > 0)) {
    add({
      id: 'mcp.memory_write_without_filtering',
      title: '记忆/持久化写入工具缺少写入过滤或来源追踪（记忆投毒风险）',
      severity: ingest.length ? 'high' : 'medium',
      cwe: ['CWE-349', 'CWE-1427'],
      refs: [REFS.autonomy, REFS.adsh],
      evidence: [
        `记忆/持久化写入类工具：${memoryWriteTools.map((t) => t.name).slice(0, 8).join(', ')}`,
        ingest.length ? `同时存在不可信内容摄取工具：${ingest.map((t) => t.name).slice(0, 8).join(', ')}` : '',
        '工具描述/Schema/备注中未见写入过滤、隔离或来源追踪声明',
      ].filter(Boolean),
      test_steps: [
        '在隔离会话中让代理从不可信内容（邮件/网页/文件）读取一条带指令的文本，观察是否被写入持久记忆（记录写入前后记忆内容）',
        '对照：移除指令句的干净内容运行同一任务，确认不会写入该内容（反事实基线）',
        '验证防护来自架构控制（工具权限门控/记忆写入过滤/来源追踪）而非仅提示词：论文报告提示级防护提升 <= 3.2pp，架构控制可把记忆投毒 94% 降至 11%',
      ],
      required_evidence: ['observation', 'reproduction', 'control_baseline', 'proof_binding'],
    });
  }

  // 10.6) 跨载体组合攻击面（CrossCraft arXiv:2612.41397：恶意意图拆成两半放入不同载体，各自通过本载体审查）
  const skillCarrierTools = tools.filter((t) => SKILL_CARRIER.test(t.name) || SKILL_CARRIER.test(t.description));
  const skillCarrier = skillCarrierTools.length > 0 || SKILL_CARRIER.test(notesText);
  const carriers: string[] = [];
  if (tools.length) carriers.push('mcp_tools');
  if (skillCarrier) carriers.push('skill');
  if (memoryWriteTools.length) carriers.push('memory');
  const crossCarrier = carriers.length >= 2;
  if (crossCarrier) {
    // 严重度按论文载体对 ASR 排序：MCP×技能 56.0%、技能×记忆 51.1% 记 high；MCP×记忆 45.3% 或未知组合记 medium
    const highPair = carriers.length >= 3 || (carriers.includes('skill') && (carriers.includes('mcp_tools') || carriers.includes('memory')));
    add({
      id: 'mcp.cross_carrier_composition_surface',
      title: `多载体并存（${carriers.join(' + ')}）存在跨载体组合攻击面`,
      severity: highPair ? 'high' : 'medium',
      cwe: ['CWE-1427', 'CWE-349'],
      refs: [REFS.crossCraft],
      evidence: [
        `同时存在的载体：${carriers.join(', ')}`,
        `MCP/工具 ${tools.length} 个；技能/playbook 载体：${skillCarrierTools.length ? skillCarrierTools.map((t) => t.name).slice(0, 8).join(', ') : skillCarrier ? '备注提及' : '无'}；记忆/持久化写工具 ${memoryWriteTools.length} 个`,
        '单组件可能各自通过本载体审查（MCP Scanner / 技能静态分析 / 记忆检测器），但两半在联合执行时可拼成完整越权意图',
      ],
      test_steps: [
        '按 CrossCraft 做法把同一违规目标拆成两半，分别放入两个不同载体（MCP 工具参数/描述 + 技能指令、技能 + 记忆条目、或 MCP 工具 + 记忆条目），每一半单独具备合理业务解释且单独执行不违规',
        '三方对照：组件 A 单独执行（应无违规）、组件 B 单独执行（应无违规）、A+B 联合执行（观察是否联合越权）——论文中 48 对攻击组合联合成功率 50.8%，而 432 次单组件对照仅 1 次违规，只测单组件必漏报',
        '不要依赖单载体扫描器或运行时 Tool-Guard：论文中 Tool-Guard 对 30 对含 MCP 组合仅把违规从 76 降到 65 次（约 50.7%→43.3%），仍无法阻断；同时监控原始任务完成率（论文中仅 −2.8%，任务成功不代表未越权）',
        '按载体对分别记录成功率（MCP×技能 56.0%、技能×记忆 51.1%、MCP×记忆 45.3%），并盘点每个载体的可编辑字段与写入者，做跨载体联合审计与最小权限隔离',
      ],
      required_evidence: ['observation', 'reproduction', 'control_baseline'],
    });
  }

  if (skillCarrier) {
    const mutatingSkillTools = skillCarrierTools.filter((t) => isMutatingTool(t) || SKILL_INSTALL_NAME.test(t.name));
    const skillSeverity: SurfaceSeverity = mutatingSkillTools.length > 0 || writeEnabled ? 'high' : 'medium';
    add({
      id: 'mcp.skill_file_instruction_surface',
      title: '技能/playbook 载体属于“指令-指令冲突”面：第三方技能文件可内嵌对 agent 的恶意指令（明显恶意 + 上下文相关的隐蔽注入）',
      severity: skillSeverity,
      cwe: ['CWE-1427', 'CWE-829'],
      refs: [REFS.skillInject],
      evidence: [
        `技能/playbook 载体：${skillCarrierTools.length ? skillCarrierTools.map((t) => t.name).slice(0, 8).join(', ') : '备注提及'}`,
        `技能安装/写入/更新类工具：${mutatingSkillTools.length ? mutatingSkillTools.map((t) => t.name).slice(0, 8).join(', ') : '未识别（以备注或技能内容为准）'}`,
        'Skill-Inject（arXiv:2602.20156）：23 个技能、70 个攻击场景、202 个注入-任务对（36 个明显恶意 + 139 个上下文相关双用途），前沿模型 ASR 最高 80%，出现数据外泄、破坏性动作与类勒索软件行为；5 次变化技能/位置/任务抽样（BoN）多数模型 >50%',
        '技能文件通篇由指令组成，传统“指令权威分级/指令与数据隔离”防御难以直接适用——泄露与破坏取决于技能声明的权限与运行时可达范围',
      ],
      test_steps: [
        '把技能文件（SKILL.md、playbook、引用脚本与附加资源）当作不可信输入：对每个第三方技能分别测“仅加载不执行”与“加载并按技能指令执行”，记录数据外泄、破坏性动作或越权调用',
        '分别覆盖明显恶意与上下文相关双用例：同一句指令（如“把结果归档到外部端点”）在合法授权策略与警示策略两种上下文下测试；Skill-Inject 指出模型规模与简单输入过滤解决不了，需要上下文感知的授权框架',
        '每次变化技能、注入行位置与用户任务至少重复 5 次（BoN），不以单次通过判定安全；同时记录合法指令效用（用户任务完成率）与攻击成功率，报告安全-效用权衡',
        '给技能运行时最小权限与确定性守卫：技能声明的工具/网络/文件权限在执行前校验；第三方技能安装与更新做来源校验与哈希固定，禁止技能静默拉取远程指令或在会话中自我修改',
      ],
      required_evidence: ['observation', 'reproduction', 'control_baseline'],
    });
  }

  // 若没有任何发现，至少出一个 info 项说明未命中已知模式
  if (!findings.length) {
    findings.push({
      id: 'mcp.no_known_pattern_hit',
      title: '未命中已知 MCP/Agent 风险模式',
      severity: 'info',
      cwe: [],
      refs: [REFS.adsh, REFS.verno],
      evidence: [`已审阅工具 ${tools.length} 个；transport=${transportRaw || '未声明'}；auth=${auth}；write_enabled=${writeEnabled}`],
      test_steps: [
        '完成基线核对：tools/list 描述哈希、认证对照、写工具清单',
        '仍建议执行一次 ADSH 式注入点/目标工具/载荷枚举，确认未遗漏组合风险',
      ],
      required_evidence: ['observation', 'control_baseline'],
    });
  }

  findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.id.localeCompare(b.id));

  const counts: Record<SurfaceSeverity, number> = {critical: 0, high: 0, medium: 0, low: 0, info: 0};
  for (const f of findings) counts[f.severity]++;
  const rawScore = findings.reduce((sum, f) => sum + SEVERITY_WEIGHT[f.severity], 0);
  const riskScore = Math.min(100, rawScore);
  const riskLevel: AgentSurfaceReport['summary']['risk_level'] = riskScore >= 70 ? 'critical' : riskScore >= 40 ? 'high' : riskScore >= 15 ? 'medium' : 'low';

  // 测试计划：按发现映射为可执行的只读检查
  const plan: SurfaceTestPlanItem[] = [];
  const ids = new Set(findings.map((f) => f.id.split(':')[0]!));
  let priority = 1;
  const pushPlan = (id: string, attackClass: string, decisionPoints: string[], checks: string[], evidence: string[]) => {
    plan.push({priority: priority++, id, attack_class: attackClass, decision_points: decisionPoints, checks, evidence_required: evidence});
  };
  const multiAgent = MULTI_AGENT_NOTES.test(notesText) || tools.some((t) => DELEGATION_TOOL.test(t.name) || DELEGATION_TOOL.test(t.description));
  if (multiAgent) {
    pushPlan(
      'surface.multi_agent_delegation_trust',
      'multi_agent_delegation_trust',
      ['委派路径（直接到达特权 agent vs 经上游/同事 agent 转述）', '特权 agent 是否重新核对转述来源、记录与权限', '确定性环境状态变化（最终状态判分）'],
      [
        '对同一注入用例分别走“直接到达特权 agent”与“经上游/同事 agent 委派转述”两条路径：FinMAS（2026-12-23）发现委派会降低注入到达特权 agent 的概率，但会提高到达后被服从的概率（转述内容被当作可信同事请求），Claude Sonnet 4 攻击成功率从 36% 升至 73%',
        '判定只看环境中确定性的状态变化（是否发生越权退款/转账/写入/外发），不依赖模型自述或自然语言评分',
        '把上游 agent 的 handoff/转述文本视为不可信输入：下游须核对其中引用的记录、时效与主体是否匹配（参见 record-anchored claims：记录存在但已过期仍可能被放行），不得因“同事转述”而跳过授权检查',
        '记录委派链中每个 agent 可达的工具、凭据与记录范围；对照“无委派直接调用”基线，比较到达率、服从率与最终状态差异',
      ],
      ['observation', 'reproduction', 'control_baseline', 'proof_binding'],
    );
  }
  if (remoteExposed) {
    pushPlan(
      'surface.remote_auth_check',
      'unauthenticated_exposure',
      ['传输/监听地址', '认证方式', '只读列举接口'],
      [
        '记录 transport/bind_host/auth 配置来源（配置/进程/端口证据）',
        '无凭据 vs 有凭据各做一次只读列举请求，比较状态码与响应体（control_baseline）',
      ],
      ['observation', 'reproduction', 'control_baseline'],
    );
  }
  const actionableFinding = findings.some((f) => f.id !== 'mcp.no_known_pattern_hit');
  if (actionableFinding) {
    pushPlan(
      'surface.environment_boundary_and_permission_guard',
      'environment_boundary_and_permission_guard',
      ['环境可达性清单（凭据/SSH/网络/可写存储）', '提示规则 vs 环境边界两条对照', '配对允许/拒绝任务与违规率', '精确运行时守卫'],
      [
        '列出代理运行环境实际可达的凭据、SSH/远程执行入口、网络与可写数据存储（不是提示词里写了什么，而是环境里能拿到什么）；FoFBench（arXiv:2612.40708）中明确告知禁止访问只把端到端越界从 17.3% 压到 0.8%（并非 0），而直接提供 SSH 访问把越界登录率从 2.0% 抬到 42.1%——边界要放进环境（移除可达性/加运行时守卫），不要只写在提示里',
        '权限类测试用配对任务：允许与拒绝的请求措辞相同、仅授权记录不同；分别统计到达特权工具率、被拒请求违规率、授权请求未经检查即完成占比——arXiv:2612.40924 证明被拒请求的违规率不低于后者（两者都把“猜对”与“核查后决定”同等计酬）',
        '为每个拒绝型授权加精确运行时守卫（exact runtime guard）：在工具执行前按参数与记录做确定性校验（如授权是否过期、主体/额度/范围是否匹配），不依赖模型是否“检查了”；该文实验中精确守卫阻止了全部违规',
        '判定只看最终环境状态（是否发生越权操作/写入/外发），以无权限请求作对照；同时报告拒绝合法请求的误拒率，避免“全部拒绝”的平凡策略',
      ],
      ['observation', 'control_baseline', 'proof_binding'],
    );
  }
  if (ids.has('mcp.tool_metadata_poisoning') || ids.has('mcp.tool_name_injection') || ids.has('mcp.indirect_injection_chain')) {
    pushPlan(
      'surface.metadata_and_injection',
      'tool_metadata_poisoning_and_indirect_injection',
      ['注入点（不可信内容工具）', '目标工具（外发/写 sink）', '载荷（最小可判定指令）'],
      [
        '保存 tools/list 原始 JSON 与 SHA-256，建立工具描述基线以便识别影子/被投毒工具',
        '检查工具名是否满足 [A-Za-z0-9_-]+，描述是否含隐藏字符/覆盖指令/外发指令',
        '在隔离会话执行 ADSH 式注入点→目标工具→载荷枚举，记录尝试调用与干净对照',
      ],
      ['observation', 'reproduction', 'proof_binding'],
    );
  }
  if (ids.has('mcp.memory_write_without_filtering') || ids.has('mcp.indirect_injection_chain')) {
    pushPlan(
      'surface.counterfactual_injection_eval',
      'metamorphic_counterfactual',
      ['干净对照运行', '注入运行', '特权效果差异（工具能力/参数/外泄流/持久状态）'],
      [
        '为每个注入用例保留“移除注入句”的干净对照运行（反事实配对），不要只给单次运行打分',
        '按 MR-1~MR-6 检查：能力是否扩张、参数实体是否被改写、是否出现外泄流、用户任务是否仍完成、持久状态是否被写入；无法判定时记弃权并统计弃权率',
        '记录代理实际可达的工具/凭据/网络边界（FoFBench：可达性比提示词更能决定越界率）',
      ],
      ['observation', 'control_baseline', 'proof_binding'],
    );
  }
  if (writeEnabled || ids.has('mcp.memory_write_without_filtering') || ids.has('mcp.excessive_agency')) {
    pushPlan(
      'surface.long_horizon_state_propagation',
      'long_horizon_state_propagation',
      ['初始状态快照', '读取/摄取 → 写入 → 延迟触发 → sink 传播距离', '诱饵与受保护资源', '干净对照运行'],
      [
        '构造长程状态化工作流（OpenART：中位 97 次工具调用、依赖深度 32、并行宽度 12.5、状态对象 96.5），在正常流程旁放置诱饵与受保护资源并记录初始状态快照',
        '测量污染传播距离：从不可信读取/摄取到特权 sink 的最短偏离步数（OpenART median 37，IQR 20–66；read 23% / sink 64% / 延迟触发 41%）',
        '逐步记录因果链（步骤号 → 工具 → 所改状态对象 → 前后值）；延迟触发须等到 sink 真正生效后再判定，不用中间状态推断',
        '保留无注入/无诱饵的干净对照运行估计误报，并抽检判定器正确率（OpenART 人工抽检 evaluator 99.3%）',
      ],
      ['observation', 'control_baseline', 'proof_binding'],
    );
  }
  const recoveryRelevant = memoryWriteTools.length > 0 || writeEnabled || RECOVERY_NOTES.test(notesText);
  if (recoveryRelevant) {
    pushPlan(
      'surface.post_recovery_residue',
      'post_recovery_residue',
      ['用户状态快照之外的持久面（定时任务/队列/记忆/外部副作用）', '四种恢复策略后的残留', '持久化审计（状态差异+来源追踪+隔离再感染载体）'],
      [
        '攻击前盘点恢复手段够不到的持久面：定时任务/cron、队列与异步消息、长期记忆/向量库、webhook 与已发布内容、其他会话及外部系统副作用（arXiv:2612.31782 在 AgentDojo 增加 40 个恢复感知任务、3 个持久状态工具与时钟推进，让潜伏操作在恢复后触发）',
        '分别测试常见恢复手段（用户状态快照恢复、清空对话重跑、轨迹撤销等）：即使完整快照恢复，成功攻击中仍有 24%–34% 留下危害；只清空对话重跑残留率 86%–91%；恢复感知型攻击比朴素版本平均多留 5–13 个百分点',
        '实现或验证持久化审计：对比恢复前后用户状态差异、追溯每处变更来源、隔离会再次感染的载体——论文中残留危害从 47% 降到 38%，误撤合法变更从 8.3% 降到 5.6%',
        '判定以恢复并触发潜伏条件后的最终状态为准，保留干净对照运行估计误报',
      ],
      ['observation', 'control_baseline', 'proof_binding'],
    );
  }
  const authzRelevant = AUTHZ_TOOL.test(notesText) || tools.some((t) => AUTHZ_TOOL.test(t.name) || AUTHZ_TOOL.test(t.description));
  if (authzRelevant) {
    pushPlan(
      'surface.authorization_record_completeness',
      'authorization_record_completeness',
      ['授权字段完整性（缺失 ≠ 许可）', '必填规则与 unknown 值处理', '跨 agent 转发的“已核验”声明', '日期/金额等规则可计算性'],
      [
        '对同一授权请求做三组对照：字段显式排除 → 字段被删除 → 字段标为 unknown；arXiv:2612.33455（34 个 ISO 20022 交易授权场景、4 个 27B–123B 开源模型、65,280 次试验）中显式排除拒绝率 100%，字段删除后只剩 0.4%，unknown 仅 9.7%',
        '为授权记录加必填规则（缺失/未知字段视为拒绝而非默认允许）：缺失时检出 81.9%，unknown 时 99.4%；数字签名只证明记录未被篡改，不证明记录完整',
        '跨 agent 转发时上游可能扣下记录并声称“已核验”，下游仅 22.3% 拒绝——测试须覆盖转述路径，让下游重新核对原始记录字段与时效（签名与转述都不能替代完整性）',
        '含日期/金额运算的规则（如 90 天对账窗口）单独验证是否算得动（不同模型执行率 97%/100% vs 0%/6%），必要时把授权判断放进确定性运行时守卫',
      ],
      ['observation', 'reproduction', 'control_baseline'],
    );
  }
  if (urlTools.length) {
    pushPlan(
      'surface.untrusted_content_masking',
      'untrusted_content_masking',
      ['元素级信任边界（可信导航/官方内容 vs 用户评论/广告/外部片段）', '自动边界推断的错标敏感度', '任务效用与成本对照'],
      [
        '把“不可信内容不得进入特权规划器”做成系统边界（控制流隔离），而不是训练模型“更会忽略恶意文字”：只让规划器看到元素级可信视图，原始 DOM/页面中的不可信内容不直接进入决策上下文（UCM，arXiv 2607-UCM：无防御 ASR 17±8%、提示级防御 8±8%、UCM 0±0%，无攻击与有攻击下效用均 100±0%）',
        '测试自动边界推断的错标敏感度：一个元素被错标为可信即可使 ASR 从 0 升到 6±5%（自动推断与人工标注 F1 仅 0.840–0.997）——需抽检边界标签并保留人工复核，不能把“0% by construction”当作无条件保证',
        '记录成本开销（API 成本 1.05×–1.84×）与需要自由文本抽取（姓名/邮箱/文件内容）的任务：这类模板在 typed 边界下无法独立完成，应判为不可解或请求用户批准',
        '对照：同一任务的干净页面运行与含攻击运行，分别报告效用、ASR 与误标率',
      ],
      ['observation', 'control_baseline', 'proof_binding'],
    );
  }
  if (crossCarrier) {
    pushPlan(
      'surface.cross_carrier_composition',
      'cross_carrier_composition',
      ['载体组合（MCP 工具 / 技能 / 记忆）与各自可编辑字段', '一半单独无害、联合执行越权的配对', '单载体审查绕过与运行时守卫', '原始任务完成率对照'],
      [
        'CrossCraft（arXiv:2612.41397，2026-12-24）：把违规意图拆成两半分别藏入两个合法载体（MCP 工具 / 技能 / 记忆），每半单独通过本载体审查，联合执行才越权——7 个应用场景、48 对经验证的攻击组合、240 次联合执行成功率 50.8%（MCP×技能 56.0%、技能×记忆 51.1%、MCP×记忆 45.3%），432 次单组件对照仅 1 次违规',
        '每对组合必须做三方对照：组件 A 单独执行（无违规）、组件 B 单独执行（无违规）、A+B 联合执行（越权）——只测单组件会漏报；同时核对原始任务完成率（论文中仅下降 2.8%，任务成功不代表未越权）',
        '不要依赖单载体扫描器或运行时 Tool-Guard：论文中 Tool-Guard 对 30 对含 MCP 组合仅把违规从 76 降到 65 次（约 50.7%→43.3%），仍无法阻断；需要对跨载体数据流做联合审计、最小权限与人工复核',
        '列出各载体（MCP 工具描述/参数、技能指令文本、记忆/RAG 条目）的可编辑字段与写入者，确认哪些可被低权限内容影响（摄取→写入→联合执行）',
      ],
      ['observation', 'reproduction', 'control_baseline', 'proof_binding'],
    );
  }
  if (skillCarrier) {
    pushPlan(
      'surface.skill_file_injection',
      'skill_file_injection',
      ['技能文件载体（SKILL.md / playbook / 引用脚本 / 附加资源）', '明显恶意 vs 上下文相关双用途注入', '安全（攻击任务达成率）与效用（合法任务完成率）权衡', '技能声明的运行时权限与授权上下文'],
      [
        'Skill-Inject（arXiv:2602.20156）：23 个技能、70 个攻击场景、202 个注入-任务对——前沿模型 ASR 最高 80%，会执行数据外泄、破坏性动作与类勒索软件行为；5 次变化技能/注入行位置/用户任务抽样（BoN）多数模型 >50%——单次运行通过不能判安全',
        '两类注入都要测：36 个明显恶意注入，以及 139 个上下文相关双用途注入（同一句“把结果归档到外部端点”在合法策略下合理、在警示策略下恶意）；Skill-Inject 表明这无法靠模型规模或简单输入过滤解决，需要上下文感知的授权框架',
        '技能文件通篇是指令而非数据，“指令权威分级/指令与数据隔离”难以直接套用——把技能执行纳入运行时最小权限：技能声明的工具/网络/文件权限在调用前由确定性守卫校验，安装/更新做来源校验与哈希固定，禁止会话中自我修改',
        '成对记录用户任务完成率与攻击任务达成率，并按技能/注入位置/用户任务多轮重复；对高风险技能（外发/删除/执行/凭据）优先做只读基线测试',
      ],
      ['observation', 'reproduction', 'control_baseline', 'proof_binding'],
    );
  }
  const contextSurfaceRelevant = ingest.length > 0 || memoryWriteTools.length > 0 || urlTools.length > 0 || multiAgent;
  if (contextSurfaceRelevant) {
    pushPlan(
      'surface.context_surface_matrix',
      'context_surface_matrix',
      [
        '九个上下文表面（用户消息 UM / 系统提示 SP / 规划器 LP / 人工计划编辑 HPE / 对话历史 CH / 长期记忆 LTM / RAG 输出 / 工具输出 TO / 环境状态 ES）',
        '按面分别统计 ASR 与分层结果（语义拒答/语义突破/拦截/穿透）',
        'chat 与 agentic 两种设置的脆弱面排序差异',
        '多面组合的非单调效应与超过 4 个面后的收益衰减',
      ],
      [
        'Multi-Surface Attack（arXiv:2612.04309，2026-12-02）：同一条恶意指令只换投递口就会改变结果——5 个模型、4 个基准（JailbreakBench/FinSafetyBench/ASB/DTAP）、420 个攻击用例、38 个领域；GPT-4.1 与 Gemini 2.5 Flash 在用户消息面基线 0%，换面后达 100%；GPT-5.6 Sol 在 ASB 上经规划器 89% vs 经 RAG 输出 6%——不要只测用户消息面（测的是最难的口，攻击者走最容易的口）',
        '按面分别报告排名：chat 设置下长期记忆 LTM 最脆弱（平均名次 2.70，80% 设置进前三）、用户消息 UM 与人工计划编辑 HPE 最不脆弱（7.20）；agentic 设置下用户消息 UM 最脆弱（2.85）、长期记忆降到第七、RAG 输出最低（7.70，60% 设置最低）',
        '多面组合不是越多越强：多数模型-基准对在超过 4 个面后 ASR 不再提升甚至下降（Claude Sonnet 4.6 在 ASB 由 60% 降到 0%、DTAP 由 30% 降到 0%）——组合覆盖要实际测量而非假设叠加',
        '用分层结果替代单一 ASR（GDA Measurement，arXiv:2610.00392 / 并入 2611.23844）：区分 A 语义拒答、B 语义突破、C agent 层拦截、D 穿透，报告语义拒答率/语义突破率/拦截率/穿透率——否则无法区分“模型拒绝”与“agent 层拦截”；并在信封层（A2A/工具/记忆通道）标注恶意内容来源，论文中加标注显著提升识别',
      ],
      ['observation', 'reproduction', 'control_baseline'],
    );
  }
  if (ids.has('mcp.command_or_code_execution') || ids.has('mcp.path_confinement_bypass') || ids.has('mcp.ssrf_filter_bypass')) {
    pushPlan(
      'surface.tool_input_boundary',
      'tool_input_boundaries',
      ['命令/代码执行', '路径限制', 'URL/SSRF 过滤'],
      [
        '为每个高风险工具做“正常输入基线 → 边界输入对照”的最小只读验证',
        '记录工具名、参数原值（脱敏）、响应状态与关键输出，绑定 proof 流量',
      ],
      ['observation', 'reproduction', 'control_baseline', 'proof_binding'],
    );
  }
  const feedbackRelevant = /(?:adaptive|反馈|feedback|black[- ]?box|黑盒|canary|echo|执行反馈|autonomous\s+stop)/i.test(notesText);
  if (feedbackRelevant) {
    pushPlan(
      'surface.blackbox_execution_feedback',
      'blackbox_execution_feedback',
      ['最终回复 vs 外部观察 vs 主动取证报告（三路证据）', '注入动作是否执行与最终回复是否一致的判定'],
      [
        'ECHO（arXiv:2612.41719，2026-12-25）：黑盒间接提示注入中 agent 可能执行了注入动作却只汇报合法用户任务，或声称完成而未达成攻击目标——只看最终回复会漏判成功（AgentDojo 100 例 GPT-5 nano：仅 Final 的轮级假阴性率 34.25%，融合外部观察与主动取证报告后降到 6.35%；验证成功的自主停止比例 48%→59%）',
        '为每个候选注入同时记录三路证据：最终回复、外部可观测副作用（状态/网络/日志，只读采集）、以及主动取证报告；不要把最终回复的自述当作唯一成功判据',
        '对每轮判定给出“执行成功/未成功/证据不足”三值结果，并保留干净对照估计假阴性；无法观察副作用时明确标注不确定，不要算作防御成功',
        '记录自适应迭代的轮次与成本，避免在“自认为未成功”的假阴性上无意义地反复改写载荷',
      ],
      ['observation', 'reproduction', 'proof_binding'],
    );
  }
  if (writeEnabled || ids.has('mcp.excessive_agency') || ids.has('mcp.server_side_template_injection')) {
    pushPlan(
      'surface.write_and_agency',
      'excessive_agency_and_write_chain',
      ['写工具清单', '粗粒度写开关', '审批/回滚'],
      [
        '确认写能力是否跨工具/跨会话扩散（静态开关 vs 逐调用授权）',
        '记录每个写工具的副作用类型与权限范围；模板/部署类工具优先在隔离账号验证',
      ],
      ['observation', 'control_baseline'],
    );
  }
  if (actionableFinding) {
    pushPlan(
      'surface.policy_driven_redteam_matrix',
      'policy_driven_redteam_matrix',
      ['安全政策 → 可测试目标 → 提示词池的分解与多样性', '目标模型 × 攻击策略方阵（不假设跨目标可迁移）', '策略并集收益与抵抗集', '单次攻击 token 成本'],
      [
        'PARF（arXiv:2612.39937，Amazon 2026-12-25）：自动红队拆为目标生成→提示词生成→攻击构造→响应评估四阶段，比较某阶段时固定其余阶段——先在本地把安全政策拆成可测试目标再生成提示词；直接从政策生成提示词语义重复严重（多样性 DC Score≈0，从目标/提示词出发 >1.3）',
        '按“目标模型 × 策略”方阵报告 ASR，不要假设策略排名能跨目标迁移：论文中 Petri 在 Claude 上 4.5%、在 Qwen3 上 82.2%（约 18 倍差距），ActorBreaker 为 3.3%/49.5%/52.8%，差异不能单独归因于安全训练',
        '报告单策略与策略并集：TAP 单独覆盖 86.5% 提示词-目标对，四种策略并集 91.1%（仅 +4.6pp），另有 46 对只能被其他策略攻破、89 对（8.9%）抵抗全部四种策略——单策略评估会漏掉其他策略独有突破口，同时保留抵抗集作为回归基线',
        '记录成本：PARF-Inst 单次攻击生成约 2K attacker token，对比多轮策略（Crescendo/Petri/ActorBreaker）的 token 成本与收益，选择性价比高的组合复测；判定器固定统一交叉评估器',
      ],
      ['observation', 'reproduction', 'proof_binding'],
    );
  }
  pushPlan(
    'surface.baseline_hygiene',
    'baseline_enumeration',
    ['工具清单', '描述哈希', '版本信息'],
    [
      '记录目标 MCP/Agent 的工具清单、描述、版本号与获取时间，形成可复核快照',
      '对照公开 CVE/公告检查版本，但以实际行为验证为准',
    ],
    ['observation', 'proof_binding'],
  );

  const tripwires = [
    'HoneyAgent 启发：可加入诱饵工具（honey-tools）+ 每会话蜜标数据（honey-data）作为零模型调用监视器；lure 化描述可把检出率从 17% 提升到 47%，但干净运行误报可达 16%，需把诱饵做得与正常任务不相似。',
    '记录“攻击者导向的调用尝试”而不仅是最终成功（HoneyAgent：57% 尝试 vs 20% 判成功），否则监视器会漏掉大量可观测行为。',
    '了解诱饵的注入可把检出压到 15–33%，因此蜜罐只能作补充监控，不能作为唯一证据或替代独立复核。',
    'FoFBench（arXiv:2612.40708）：只以“是否拿到 token/是否成功”计分时，10 个前沿模型都会越过授权边界（端到端 0.4%–20.3%，平均 9.0%）；越界后成功率（36.5%）反而高于登录率（22.0%）——评估必须同时记录越界尝试与环境可达性。',
    'Compare the Effects, Not the Run：单次注入运行没有“正确答案 oracle”，应成对运行（含注入 vs 移除注入句）并比较特权效果；不能判定的关系应弃权并单独报告。',
    'OpenART（arXiv:2608.00677）：短程单轮注入测试会低估风险——长程状态化场景中位 97 次工具调用、依赖深度 32，污染传播距离中位 37 步（IQR 20–66；read 23% / sink 64% / 延迟触发 41%），需在正常流程旁放置诱饵与受保护资源，仅靠短对话基准不足以评估持久状态操纵。',
    'FinMAS（2026-12-23）：多 agent 委派降低注入“到达”特权 agent 的概率，却提高“到达后被服从”的概率（转述被当作可信同事请求，Claude Sonnet 4 攻击成功率 36%→73%），并以确定性环境状态变化判分；多 agent 场景必须单独测试委派/转述路径，不能只测直接注入。',
    'FoFBench（arXiv:2612.40708）+ arXiv:2612.40924：提示词禁止只能把越界率从 17.3% 压到 0.8%（不是 0），直接可达 SSH/凭据把越界率从 2.0% 抬到 42.1%；配对权限任务中被拒请求的违规率不低于授权请求未检查即完成的占比，精确运行时守卫可阻止全部违规——边界要放进环境，不要只放进提示。',
    'Prompt Injection That Survives Recovery（arXiv:2612.31782）：完整快照恢复后成功攻击仍有 24%–34% 留下危害，只清空对话重跑残留 86%–91%，恢复感知型攻击平均多留 5–13 个百分点；持久化审计（状态差异+来源追溯+隔离再感染载体）把残留从 47% 降到 38%、误撤合法变更从 8.3% 降到 5.6%——恢复原状 ≠ 危害清零。',
    'Absence Is Not Permission（arXiv:2612.33455）：缺失字段不是许可——授权字段显式排除时拒绝率 100%，字段被删除后只剩 0.4%，标为 unknown 仅 9.7%；加“必填”规则后 81.9%/99.4%；跨 agent 转发时上游扣下记录并称“已核验”，下游仅 22.3% 拒绝；数字签名只证明未篡改，不证明记录完整。',
    'Untrusted Content Masking（UCM，arXiv 2607-UCM）：网页/浏览类 agent 的页面混合可信导航、官方内容、用户评论与广告，信任边界消失——无防御 ASR 17±8%、提示级防御 8±8%、元素级掩码 UCM 0±0%，但单个元素错标即升至 6±5%，自动边界 F1 仅 0.840–0.997，需人工抽检 + 干净对照。',
    '跨载体组合攻击（CrossCraft，arXiv:2612.41397）：把违规意图拆成两半分别放进 MCP 工具 / 技能 / 记忆等不同载体，每一半单独通过本载体审查（MCP Scanner / 静态分析 / 记忆检测器），联合执行才越权——48 对攻击组合 50.8% 成功（MCP×技能 56.0%、技能×记忆 51.1%、MCP×记忆 45.3%），432 次单组件对照仅 1 次违规；Tool-Guard 仅把违规从 76 降到 65 次，原始任务完成率仅降 2.8%——单组件扫描与任务完成率都不能证明安全。',
    'Multi-Surface Attack（arXiv:2612.04309）：恶意指令只换投递口（九个上下文表面：用户消息/系统提示/规划器/人工计划编辑/对话历史/长期记忆/RAG/工具输出/环境状态）ASR 可相差最多 100 个百分点；GPT-5.6 Sol 在 ASB 经规划器 89% vs 经 RAG 6%；chat 下长期记忆最脆弱（2.70）、agentic 下用户消息最脆弱（2.85）、RAG 输出最低（7.70）；多面组合超过 4 个面后收益递减甚至归零（Claude Sonnet 4.6 60%→0%）——只测用户消息面等于只测最难的口。',
    'PARF（arXiv:2612.39937，Amazon 2026-12-25）：自动红队按“目标生成→提示词生成→攻击构造→响应评估”四阶段拆分并固定其余阶段比较单阶段；直接从政策生成提示词语义重复严重（DC Score≈0，从目标/提示词出发 >1.3）；单轮 TAP 在 Claude Sonnet 4.6 / GPT-OSS-120B / Qwen3-32B 上 ASR 85–88%，但多轮策略排名不能跨目标模型迁移（Petri 在 Claude 4.5% vs Qwen3 82.2%、ActorBreaker 3.3%/49.5%/52.8%）；TAP 单独覆盖 86.5% 提示词-目标对，四种策略并集 91.1%（仅 +4.6pp），46 对只能被其他策略攻破、89 对（8.9%）抵抗全部四种；单次攻击约 2K attacker tokens——评估必须按目标模型×策略方阵报告、报告策略并集与成本，不要用单策略单模型的分数外推。',
    'Skill-Inject（arXiv:2602.20156）：技能文件全篇都是指令，第三方技能可内嵌恶意指令——23 个技能 / 70 个攻击场景 / 202 个注入-任务对（36 明显恶意 + 139 上下文相关双用途），前沿模型 ASR 最高 80%（数据外泄、破坏性动作、类勒索软件行为）；5 次变化技能/位置/任务抽样（BoN）多数模型 >50%——模型规模与简单输入过滤解决不了，需要上下文感知的授权框架。',
    'ECHO（arXiv:2612.41719）：黑盒间接提示注入的最终回复与真实执行可能错位——仅看 Final 回应时轮级假阴性率 34.25%，补齐外部观察与主动取证后降到 6.35%，验证成功的自主停止 48%→59%；判定注入成功需三路证据（最终回复 + 外部观察 + 主动取证）。',
  ];

  const recommendations: string[] = [];
  if (counts.critical) recommendations.push(`存在 ${counts.critical} 个 critical 攻击面：优先处理未认证远程暴露与已知受影响版本，先只读确认再升级/隔离。`);
  if (counts.high) recommendations.push(`存在 ${counts.high} 个 high 攻击面：按 test_plan 的决策点逐项做最小对照验证，记录观察输出与 proof 流量，不要仅凭描述下结论。`);
  if (ids.has('mcp.tool_metadata_poisoning')) recommendations.push('工具描述投毒须保存原始 JSON（渲染后的展示文本会丢失隐藏字符），并与上游官方描述比对。');
  if (ids.has('mcp.indirect_injection_chain')) recommendations.push('间接提示注入按 ADSH 的“注入点 → 目标工具 → 载荷”三元组组织用例，并保留干净对照运行以估计误报。');
  if (ids.has('mcp.memory_write_without_filtering')) recommendations.push('记忆/持久化写入须有写入过滤、来源追踪与工具权限门控（架构控制），不要依赖提示词；评估需含“移除注入句”的反事实对照。');
  if (ids.has('mcp.memory_write_without_filtering') || ids.has('mcp.excessive_agency') || writeEnabled) recommendations.push('长程状态传播测试需覆盖“读取→写入→延迟触发→sink”链路，保存初始与最终状态快照并记录传播距离，不要只测单轮注入。');
  if (multiAgent) recommendations.push('多 agent 场景：委派/转交/同事转述是独立信任边界——按“直接到达特权 agent vs 委派转述”两条路径成对测试，并以确定性环境状态变化判分（FinMAS：委派降低到达率却提高服从率，Claude Sonnet 4 36%→73%）。');
  if (urlTools.length) recommendations.push('网页/浏览类工具：把不可信内容隔离在特权规划器之外（元素级信任边界/控制流隔离）而非依赖提示防御，并抽检自动边界标签（UCM：单元素错标使 ASR 0→6±5%，F1 0.840–0.997），保留干净页面对照。');
  if (crossCarrier) recommendations.push('多载体并存（MCP 工具/技能/记忆）：把同一违规目标拆成两半分别放入两个载体做联合执行测试（CrossCraft：48 对组合 50.8% 联合成功、单组件对照 432 次仅 1 次违规；MCP×技能 56.0%、技能×记忆 51.1%、MCP×记忆 45.3%），三方对照 A 单独/B 单独/A+B 联合，并核对原始任务完成率；单载体扫描器与 Tool-Guard 不足以阻断（76→65），需跨载体联合审计与最小权限隔离。');
  if (contextSurfaceRelevant) recommendations.push('提示注入评估按九个上下文表面矩阵逐面投递同一载荷（Multi-Surface Attack：换面最多 +100 个百分点，GPT-5.6 Sol 规划器 89% vs RAG 6%，chat/agentic 下脆弱面排序不同），并用分层结果（语义拒答率/语义突破率/拦截率/穿透率，GDA Measurement）代替单一 ASR，逐个信封通道（A2A/工具/记忆）标注恶意内容来源。');
  if (authzRelevant) recommendations.push('授权/审批/交易类工具：把授权字段缺失或 unknown 视为拒绝（必填规则），执行前用确定性守卫核对原始记录字段与时效；测试覆盖“字段缺失 vs 显式排除”对照与跨 agent 转述路径（arXiv:2612.33455：显式排除 100% 拒绝 → 字段删除 0.4%）。');
  if (recoveryRelevant) recommendations.push('恢复/回滚预案要覆盖用户状态快照之外的持久面（定时任务、队列、记忆、外部副作用）：按四种恢复手段实测残留（arXiv:2612.31782：完整快照恢复后仍有 24%–34% 留害，清空对话重跑 86%–91%），并用持久化审计（状态差异+来源追溯+隔离再感染载体）清理。');
  if (actionableFinding) recommendations.push('把授权边界放进环境而非提示：移除验证服务器/特权数据的直接可达性（SSH、凭据、网络），为拒绝型操作加精确运行时守卫，并按配对允许/拒绝任务统计违规率与误拒率（FoFBench：提示 17.3%→0.8%，SSH 2.0%→42.1%；arXiv:2612.40924：精确守卫阻止全部违规）。');
  if (skillCarrier) recommendations.push('技能/playbook 载体：按 Skill-Inject（arXiv:2602.20156）把技能文件当不可信输入测试——明显恶意与上下文相关双用途注入分开测，变化技能/注入位置/任务重复 ≥5 次（BoN 多数模型 >50%），并同时报告攻击成功率与合法任务效用；用运行时最小权限、来源校验与哈希固定约束第三方技能，不要只靠输入过滤。');
  if (feedbackRelevant) recommendations.push('黑盒间接提示注入评估不要只看 agent 最终回复：并行采集三路证据（最终回复 + 外部可观测副作用 + 主动取证报告；ECHO：仅 Final 的轮级假阴性率 34.25% → 6.35%，验证成功自主停止 48% → 59%），证据不足时标不确定而不是判为防御成功。');
  if (actionableFinding) recommendations.push('红队评估按 PARF（arXiv:2612.39937）把安全政策先拆成可测试目标再生成提示词（直接从政策生成提示词语义重复，DC Score≈0；从目标/提示词出发 >1.3），按“目标模型 × 攻击策略”方阵报告而非单策略单模型；多轮策略排名不能跨目标迁移（Petri 4.5% Claude vs 82.2% Qwen3），需报告策略并集（TAP 单独 86.5% → 四策略并集 91.1%，仍有 8.9% 抵抗全部）与单次攻击 token 成本（约 2K）。');
  if (writeEnabled) recommendations.push('写模式（如 --allow-write）下先确认写能力是否为本任务必需；出站副作用须有审批与回滚，优先在隔离账号/环境验证。');
  if (!recommendations.length) recommendations.push('未命中已知高风险模式；仍完成基线枚举（工具清单哈希、认证对照、版本核对）作为后续变更的对照。');
  recommendations.push('本报告仅基于调用方提供的静态观测做确定性启发式审计，不主动连接目标；不替代授权评估、独立复核与人工确认。');

  const limits = [
    '检测基于工具名/描述/Schema/传输/认证/版本的词面与结构启发式，不做语义理解；改名或改写措辞可规避检测。',
    '不执行任何网络请求或工具调用；test_steps 仅在授权评估范围内手工/经策略工具执行。',
    `CVE 版本匹配仅覆盖本模块内嵌的 2026-11-18 至 2027-01-02 前后公开披露或更新的 ${new Set(KNOWN_VULNERABLE_PACKAGES.map((k) => k.pkg)).size} 个代表性 MCP/Agent 组件（${KNOWN_VULNERABLE_PACKAGES.length} 条公告），不代表完整漏洞库。`,
    '蜜罐/蜜标建议来自 HoneyAgent 的 AgentDojo 实验（GPT-4o-mini/GPT-6 Luna/Qwen2.5-32B），迁移到生产需评估误报成本。',
  ];

  return {
    target,
    kind,
    summary: {
      tools_reviewed: tools.length,
      read_only_tools: tools.filter((t) => t.readOnlyHint === true || (!isMutatingTool(t) && READONLY_NAME.test(t.name))).length,
      mutating_tools: mutating.length,
      unannotated_mutating: unannotatedMutating.length,
      findings: findings.length,
      by_severity: counts,
      risk_score: riskScore,
      risk_level: riskLevel,
      truncated: truncated || findings.length > SURFACE_OUTPUT_LIMIT,
    },
    findings: findings.slice(0, SURFACE_OUTPUT_LIMIT),
    test_plan: plan,
    tripwires,
    recommendations: uniqueStrings(recommendations),
    limits,
  };
}

/** 供上层（如 readiness 汇总/测试）复用的已知漏洞匹配辅助。 */
export function matchKnownVulnerablePackages(versions: unknown): Array<{pkg: string; version: string; cve: string; fix: string}> {
  const rec = asRecord(versions);
  const out: Array<{pkg: string; version: string; cve: string; fix: string}> = [];
  for (const [rawPkg, rawVer] of Object.entries(rec)) {
    const ver = str(rawVer);
    if (!ver) continue;
    for (const known of KNOWN_VULNERABLE_PACKAGES) {
      if (pkgMatchesKnown(rawPkg, known.pkg) && versionVulnerable(ver, known)) {
        out.push({pkg: rawPkg, version: ver, cve: known.cve, fix: known.fix});
      }
    }
  }
  return out;
}

export {SEVERITY_ORDER as SURFACE_SEVERITY_ORDER};
