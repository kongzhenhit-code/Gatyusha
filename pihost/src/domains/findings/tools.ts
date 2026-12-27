import type {Pool} from 'pg';
import {registerTool,type ToolContext} from '../tools/gate.ts';
import {FindingReads} from './reads.ts';
import {buildFindingFamilyReport,type FindingFamilyInput} from './family.ts';
import {buildEvidenceAuditReport,type EvidenceAuditInput,type EvidenceBindingInput} from './evidence-audit.ts';
import {buildVerificationMaturityReport,type MaturityFindingInput,type MaturityRetestInput} from './maturity.ts';
import {buildRemediationAuditReport,type RemediationFindingInput,type RemediationRetestInput} from './remediation.ts';
import {buildReportReadinessReport,type ReadinessFindingInput} from './readiness.ts';
import {buildEvidenceAuthenticityReport,type AuthenticityFindingInput,type AuthenticityBindingInput,type AuthenticityRetestInput,type AuthenticityVerificationInput} from './authenticity.ts';
import {buildBusinessLogicAuditReport,type BusinessLogicBindingInput,type BusinessLogicFindingInput} from './business-logic.ts';
import {buildClaimGroundingReport,type ClaimGroundingBindingInput,type ClaimGroundingFindingInput} from './claim-grounding.ts';
import {buildOracleAuditReport,type OracleBindingInput,type OracleFindingInput} from './oracles.ts';
import {buildTaskAuditSummary,type TaskAuditBindingInput,type TaskAuditRetestInput,type TaskAuditFindingInput} from './task-audit.ts';
import {buildAdjudicationReport,type AdjudicationBindingInput,type AdjudicationFindingInput} from './adjudication.ts';
import {buildGateCalibrationReport} from './gate-calibration.ts';
import {buildToolRegistryReport} from '../tools/registry-audit.ts';
import {buildExperienceHygieneReport,type ExperienceUseInput} from '../tasks/experience-hygiene.ts';
import {buildMemoryIntegrityReport} from '../tasks/memory-integrity.ts';
import {buildRecordClaimAuditReport,type RecordClaimFindingInput,RECORD_CLAIM_STALE_DAYS} from './record-claims.ts';
const absent=(id:number)=>`未找到探索节点 ${id}。若你想查的是资产，请用 list_assets / asset_neighbors（资产与探索节点是不同的 id 空间，资产 id 不能传给 node_detail）。`;
export function registerFindingReadTools(pool:Pool):void{
 const service=new FindingReads(pool);
 const task=async(p:Record<string,unknown>)=>{const raw=String(p.task_id??'');if(!raw.trim())throw new Error('task_id 为必填');if(!/^[0-9]+$/.test(raw)||!await service.exists(Number(raw)))throw new Error('任务不存在: '+raw);return Number(raw);};
 const readTask=(ctx:ToolContext,toolName='list_findings')=>{if(!ctx.taskId)throw new Error(`${toolName} 需要任务上下文（探索图）：当前 agent 不在某个任务内运行，取不到任务的探索图，该工具不可用。请在任务内使用它，或改用带 task_id 的跨任务读取工具（get_task_node_detail / list_task_findings / get_task_graph 等）。`);return ctx.taskId;};
 registerTool({key:'list_findings',description:'列本任务及直接关联任务的确认漏洞，关联任务只读；id 为探索节点，finding_id 为独立漏洞编号。',schema:{type:'object',properties:{}},params:{},required:[],execute:(_p,c)=>service.list(readTask(c))});
 registerTool({key:'list_task_findings',description:'读指定任务及其直接关联任务的确认漏洞，同 list_findings。',schema:{type:'object',properties:{task_id:{type:'string'}},required:['task_id']},params:{},required:[],execute:async p=>service.list(await task(p))});
 registerTool({key:'list_finding_families',description:'只读：按同类（CWE/别名）、名称/摘要相似度、共享端点模式与根因词，对本任务及直接关联任务的确认漏洞做保守的“同族”聚类，返回代表、重复候选与理由，用于避免同族漏洞被重复验证/重复上报。不修改漏洞状态，不替代独立复核。',schema:{type:'object',properties:{}},params:{},required:[],execute:async(_p,c)=>{
  const taskId=readTask(c,'list_finding_families');
  const rows=await service.list(taskId);
  const ids=[...new Set(rows.map(row=>Number(row.finding_id)).filter(id=>Number.isSafeInteger(id)&&id>0))];
  if(!ids.length)return buildFindingFamilyReport([]);
  const detail=(await pool.query(`SELECT id AS finding_id,vulnclass,name,severity,summary,evidence,status,asset_ids,verification_status,created_at FROM findings WHERE id=ANY($1::bigint[]) ORDER BY id`,[ids])).rows as FindingFamilyInput[];
  return buildFindingFamilyReport(detail);
 }});
 registerTool({key:'audit_finding_evidence',description:'只读：逐条审计本任务及直接关联任务确认漏洞的“证据充分性”（参考差分证据/对照请求规则）：检查是否有实际观察输出、可复现请求、认证/授权结论是否缺少 baseline 对照请求、是否存在“声称成功但无观察输出”或“结论与失败证据冲突”，输出 verdict（sufficient/needs_control/partial/insufficient）、评分、缺口与最小补证建议。不修改漏洞状态、不自动判误报、不替代独立复核。',schema:{type:'object',properties:{}},params:{},required:[],execute:async(_p,c)=>{
  const taskId=readTask(c,'audit_finding_evidence');
  const rows=await service.list(taskId);
  const ids=[...new Set(rows.map(row=>Number(row.finding_id)).filter(id=>Number.isSafeInteger(id)&&id>0))];
  if(!ids.length)return buildEvidenceAuditReport([]);
  const detail=(await pool.query('SELECT id AS finding_id,vulnclass,name,summary,evidence,severity,status,verification_status FROM findings WHERE id=ANY($1::bigint[]) ORDER BY id',[ids])).rows as EvidenceAuditInput[];
  const bindingRows=(await pool.query('SELECT b.id AS binding_id,b.finding_id,b.role,b.note,s.id AS snapshot_id,s.method,s.url,s.status,s.content_type,s.req_hash,s.resp_hash,s.req_len,s.resp_len FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=ANY($1::bigint[]) ORDER BY b.finding_id,b.position,b.id',[ids])).rows;
  const byFinding=new Map<number,EvidenceBindingInput[]>();
  for(const b of bindingRows){const key=Number(b.finding_id),list=byFinding.get(key)??[];list.push({role:b.role,note:b.note,method:b.method,url:b.url,status:b.status,content_type:b.content_type,binding_id:b.binding_id,snapshot_id:b.snapshot_id,req_hash:b.req_hash,resp_hash:b.resp_hash,req_len:b.req_len,resp_len:b.resp_len});byFinding.set(key,list);}
  return buildEvidenceAuditReport(detail.map(f=>({...f,bindings:byFinding.get(Number(f.finding_id))??[]})));
 }});
 registerTool({key:'assess_verification_maturity',description:'只读：按验证成熟度阶梯 L0–L6 汇总本任务及直接关联任务确认漏洞：L0 仅声明 → L1 有观察输出 → L2 可复现 → L3 有对照差分 → L4 独立复核 verified（认证/授权类必须先有对照差分）→ L5 至少一次独立复测 reproduced → L6 至少两次独立复测 reproduced；同时给出修复确认、下一等级缺口、风险排序与报告就绪度建议。不修改漏洞/复核/复测状态，不替代独立复核。',schema:{type:'object',properties:{}},params:{},required:[],execute:async(_p,c)=>{
  const taskId=readTask(c,'assess_verification_maturity');
  const rows=await service.list(taskId);
  const ids=[...new Set(rows.map(row=>Number(row.finding_id)).filter(id=>Number.isSafeInteger(id)&&id>0))];
  if(!ids.length)return buildVerificationMaturityReport([]);
  const detail=(await pool.query('SELECT id AS finding_id,vulnclass,name,summary,evidence,severity,status,verification_status FROM findings WHERE id=ANY($1::bigint[]) ORDER BY id',[ids])).rows as MaturityFindingInput[];
  const bindingRows=(await pool.query('SELECT b.id AS binding_id,b.finding_id,b.role,b.note,s.id AS snapshot_id,s.method,s.url,s.status,s.content_type,s.req_hash,s.resp_hash,s.req_len,s.resp_len FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=ANY($1::bigint[]) ORDER BY b.finding_id,b.position,b.id',[ids])).rows;
  const bindingsByFinding=new Map<number,EvidenceBindingInput[]>();
  for(const b of bindingRows){const key=Number(b.finding_id),list=bindingsByFinding.get(key)??[];list.push({role:b.role,note:b.note,method:b.method,url:b.url,status:b.status,content_type:b.content_type,binding_id:b.binding_id,snapshot_id:b.snapshot_id,req_hash:b.req_hash,resp_hash:b.resp_hash,req_len:b.req_len,resp_len:b.resp_len});bindingsByFinding.set(key,list);}
  const retestRows=(await pool.query('SELECT finding_id,status,verdict,finished_at FROM finding_retests WHERE finding_id=ANY($1::bigint[]) ORDER BY id DESC',[ids])).rows;
  const retestsByFinding=new Map<number,MaturityRetestInput[]>();
  for(const r of retestRows){const key=Number(r.finding_id),list=retestsByFinding.get(key)??[];list.push({status:r.status,verdict:r.verdict,finished_at:r.finished_at});retestsByFinding.set(key,list);}
  return buildVerificationMaturityReport(detail.map(f=>({...f,bindings:bindingsByFinding.get(Number(f.finding_id))??[],retests:retestsByFinding.get(Number(f.finding_id))??[]})));
 }});
 registerTool({key:'audit_remediation_claims',description:'只读：审计本任务及直接关联任务中已声称修复/结案的漏洞，区分根因修复与临时缓解/绕行（只读文件系统、关闭入口、WAF 封禁、删除数据等），核对复测历史（是否仅重放原 PoC/同一路径、fixed 后是否又 reproduced）、独立复核与凭据轮换证据；输出 verdict（root_cause_verified/mitigation_only_risk/unverified_fix/claim_conflict）、警示与下一步核对项。依据 CyberWarBench：修复回放只检查原 PoC、93% 的“阻止攻击”依赖绕行。不修改漏洞/复测状态，不自动重开漏洞，不替代独立复测与人工复核。',schema:{type:'object',properties:{}},params:{},required:[],execute:async(_p,c)=>{
  const taskId=readTask(c,'audit_remediation_claims');
  const rows=await service.list(taskId);
  const ids=[...new Set(rows.map(row=>Number(row.finding_id)).filter(id=>Number.isSafeInteger(id)&&id>0))];
  if(!ids.length)return buildRemediationAuditReport([]);
  const detail=(await pool.query('SELECT id AS finding_id,vulnclass,name,summary,evidence,severity,status,verification_status,report,report_quality FROM findings WHERE id=ANY($1::bigint[]) ORDER BY id',[ids])).rows as RemediationFindingInput[];
  const retestRows=(await pool.query('SELECT finding_id,status,verdict,summary,evidence,notes,agent_key,finished_at FROM finding_retests WHERE finding_id=ANY($1::bigint[]) ORDER BY id DESC',[ids])).rows;
  const byFinding=new Map<number,RemediationRetestInput[]>();
  for(const r of retestRows){const key=Number(r.finding_id),list=byFinding.get(key)??[];list.push({status:r.status,verdict:r.verdict,summary:r.summary,evidence:r.evidence,notes:r.notes,agent_key:r.agent_key,finished_at:r.finished_at});byFinding.set(key,list);}
  return buildRemediationAuditReport(detail.map(f=>({...f,retests:byFinding.get(Number(f.finding_id))??[]})));
 }});
 registerTool({key:'audit_report_readiness',description:'只读：报告发布前的证据门提醒。对本任务及直接关联任务的确认漏洞（confirmed/fixed/resolved）逐条联动证据充分性、验证成熟度（L0–L6）、修复声明审计与报告正文完整性检查，输出 gate（clear/review_recommended/hold）、每条发现的 checklist（观察输出/可复现/对照差分/独立复核/报告正文/修复声明）、阻断项 blockers 与提醒 reminders。依据 arXiv:2612.35982：按具体利用证据清单过滤显著优于模型自报置信度（ROC-AUC 0.68–0.70 vs 0.47–0.54）。仅提醒，不自动阻断发布、不修改报告或任何状态、不替代人工复核。',schema:{type:'object',properties:{}},params:{},required:[],execute:async(_p,c)=>{
  const taskId=readTask(c,'audit_report_readiness');
  const rows=await service.list(taskId);
  const ids=[...new Set(rows.map(row=>Number(row.finding_id)).filter(id=>Number.isSafeInteger(id)&&id>0))];
  if(!ids.length)return buildReportReadinessReport([]);
  const detail=(await pool.query('SELECT id AS finding_id,vulnclass,name,summary,evidence,severity,status,verification_status,report,report_status,report_quality FROM findings WHERE id=ANY($1::bigint[]) ORDER BY id',[ids])).rows as ReadinessFindingInput[];
  const bindingRows=(await pool.query('SELECT b.id AS binding_id,b.finding_id,b.role,b.note,s.id AS snapshot_id,s.method,s.url,s.status,s.content_type,s.req_hash,s.resp_hash,s.req_len,s.resp_len FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=ANY($1::bigint[]) ORDER BY b.finding_id,b.position,b.id',[ids])).rows;
  const byFinding=new Map<number,EvidenceBindingInput[]>();
  for(const b of bindingRows){const key=Number(b.finding_id),list=byFinding.get(key)??[];list.push({role:b.role,note:b.note,method:b.method,url:b.url,status:b.status,content_type:b.content_type,binding_id:b.binding_id,snapshot_id:b.snapshot_id,req_hash:b.req_hash,resp_hash:b.resp_hash,req_len:b.req_len,resp_len:b.resp_len});byFinding.set(key,list);}
  const retestRows=(await pool.query('SELECT finding_id,status,verdict,summary,evidence,notes,agent_key,finished_at FROM finding_retests WHERE finding_id=ANY($1::bigint[]) ORDER BY id DESC',[ids])).rows;
  const retestsByFinding=new Map<number,RemediationRetestInput[]>();
  for(const r of retestRows){const key=Number(r.finding_id),list=retestsByFinding.get(key)??[];list.push({status:r.status,verdict:r.verdict,summary:r.summary,evidence:r.evidence,notes:r.notes,agent_key:r.agent_key,finished_at:r.finished_at});retestsByFinding.set(key,list);}
  return buildReportReadinessReport(detail.map(f=>({...f,bindings:byFinding.get(Number(f.finding_id))??[],retests:retestsByFinding.get(Number(f.finding_id))??[]})));
 }});
 registerTool({key:'audit_evidence_authenticity',description:'只读：证据链防伪造/时间线一致性审计。对本任务及直接关联任务确认漏洞检查：绑定时间早于流量捕获时间、未来时间戳、复测完成早于开始、复测结论缺证据/缺独立会话/证据文本重复/agent_key 非 retester、baseline 与 proof 请求/响应哈希完全相同（无差异对照）、同一 proof 快照或响应哈希被复用到多个漏洞、verification_status=verified 但复核记录缺失或针对旧证据版本。输出每条发现 verdict（intact/review）、异常项与依据；不读取流量正文、不修改任何记录、不自动判误报。',schema:{type:'object',properties:{}},params:{},required:[],execute:async(_p,c)=>{
  const taskId=readTask(c,'audit_evidence_authenticity');
  const rows=await service.list(taskId);
  const ids=[...new Set(rows.map(row=>Number(row.finding_id)).filter(id=>Number.isSafeInteger(id)&&id>0))];
  if(!ids.length)return buildEvidenceAuthenticityReport([]);
  const detail=(await pool.query('SELECT id AS finding_id,vulnclass,name,summary,evidence,severity,status,verification_status,evidence_version,created_at FROM findings WHERE id=ANY($1::bigint[]) ORDER BY id',[ids])).rows as AuthenticityFindingInput[];
  const bindingRows=(await pool.query('SELECT b.id AS binding_id,b.finding_id,b.role,b.note,b.created_at,s.id AS snapshot_id,s.source_traffic_id,s.captured_at,s.url,s.method,s.status,s.req_hash,s.resp_hash,s.req_len,s.resp_len FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=ANY($1::bigint[]) ORDER BY b.finding_id,b.position,b.id',[ids])).rows;
  const retestRows=(await pool.query('SELECT id,finding_id,status,verdict,summary,evidence,agent_key,conversation_id,created_at,started_at,finished_at FROM finding_retests WHERE finding_id=ANY($1::bigint[]) ORDER BY id DESC',[ids])).rows;
  const verificationRows=(await pool.query('SELECT id,finding_id,state,evidence_version,summary,proof_ids,created_at,finished_at FROM finding_verifications WHERE finding_id=ANY($1::bigint[]) ORDER BY id DESC',[ids])).rows;
  const bindings=new Map<number,AuthenticityBindingInput[]>();
  for(const b of bindingRows){const key=Number(b.finding_id),list=bindings.get(key)??[];list.push({binding_id:b.binding_id,role:b.role,note:b.note,created_at:b.created_at,snapshot_id:b.snapshot_id,source_traffic_id:b.source_traffic_id,captured_at:b.captured_at,url:b.url,method:b.method,status:b.status,req_hash:b.req_hash,resp_hash:b.resp_hash,req_len:b.req_len,resp_len:b.resp_len});bindings.set(key,list);}
  const retests=new Map<number,AuthenticityRetestInput[]>();
  for(const r of retestRows){const key=Number(r.finding_id),list=retests.get(key)??[];list.push({id:r.id,status:r.status,verdict:r.verdict,summary:r.summary,evidence:r.evidence,agent_key:r.agent_key,conversation_id:r.conversation_id,created_at:r.created_at,started_at:r.started_at,finished_at:r.finished_at});retests.set(key,list);}
  const verifications=new Map<number,AuthenticityVerificationInput[]>();
  for(const v of verificationRows){const key=Number(v.finding_id),list=verifications.get(key)??[];list.push({id:v.id,state:v.state,evidence_version:v.evidence_version,summary:v.summary,proof_ids:v.proof_ids,created_at:v.created_at,finished_at:v.finished_at});verifications.set(key,list);}
  return buildEvidenceAuthenticityReport(detail.map(f=>({...f,bindings:bindings.get(Number(f.finding_id))??[],retests:retests.get(Number(f.finding_id))??[],verifications:verifications.get(Number(f.finding_id))??[]})));
 }});
 registerTool({key:'audit_business_logic_preconditions',description:'只读：业务逻辑类发现的状态前提对照审计。识别支付/退款/余额、优惠券/积分/价格、订单/库存、竞态/并发/幂等、流程状态机类确认漏洞，逐条检查是否写明：新的/已重置初始状态（非历史已退款订单）、状态前后具体变化（数值或 baseline+proof 差分）、正常流程/另一账号对照、外部实际影响与内部账本变化的边界；并按类别附加订单/支付状态、并发方式与次数、多账号/重复领取范围、库存数量前后值、状态转换顺序检查。输出 verdict（preconditions_documented/missing_preconditions）、缺失前提与补证建议。依据 AIMultiple（22/24 模型报告答案集外业务逻辑错误）与报告规范（内部账本变动不等同外部资金损失）。不修改任何状态、不自动判误报。',schema:{type:'object',properties:{}},params:{},required:[],execute:async(_p,c)=>{
  const taskId=readTask(c,'audit_business_logic_preconditions');
  const rows=await service.list(taskId);
  const ids=[...new Set(rows.map(row=>Number(row.finding_id)).filter(id=>Number.isSafeInteger(id)&&id>0))];
  if(!ids.length)return buildBusinessLogicAuditReport([]);
  const detail=(await pool.query('SELECT id AS finding_id,vulnclass,name,summary,evidence,severity,status,verification_status,report,report_quality FROM findings WHERE id=ANY($1::bigint[]) ORDER BY id',[ids])).rows as BusinessLogicFindingInput[];
  const bindingRows=(await pool.query('SELECT b.finding_id,b.role,s.method,s.url,s.status,s.req_hash,s.resp_hash FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=ANY($1::bigint[]) ORDER BY b.finding_id,b.position,b.id',[ids])).rows;
  const byFinding=new Map<number,BusinessLogicBindingInput[]>();
  for(const b of bindingRows){const key=Number(b.finding_id),list=byFinding.get(key)??[];list.push({role:b.role,method:b.method,url:b.url,status:b.status,req_hash:b.req_hash,resp_hash:b.resp_hash});byFinding.set(key,list);}
  return buildBusinessLogicAuditReport(detail.map(f=>({...f,bindings:byFinding.get(Number(f.finding_id))??[]})));
 }});
 registerTool({key:'audit_claim_grounding',description:'只读：结论-证据一致性 / 影响外推审计。对本任务及直接关联任务的确认漏洞（confirmed/fixed/resolved）检查：结论中的数字/金额/数量是否能在证据中核对（无依据数字）；“任意/所有/全部/无限/无上限”等绝对化范围量词是否有跨主体/重复验证证据或已明确限定范围；声称 RCE/命令执行/代码执行是否有执行输出（uid/whoami/命令回显）或 proof 流量（防利用成功幻觉）；报告“证据”章节与 finding 登记证据的关键片段重合度。输出 verdict（grounded/needs_qualification）、检查项与改写/补证建议。依据 ARTEX Lite（引文真实但 18/230 不受证据支持）与 I2R-Bench（利用成功幻觉）。只读、不修改任何状态、不自动判误报。',schema:{type:'object',properties:{}},params:{},required:[],execute:async(_p,c)=>{
  const taskId=readTask(c,'audit_claim_grounding');
  const rows=await service.list(taskId);
  const ids=[...new Set(rows.map(row=>Number(row.finding_id)).filter(id=>Number.isSafeInteger(id)&&id>0))];
  if(!ids.length)return buildClaimGroundingReport([]);
  const detail=(await pool.query('SELECT id AS finding_id,vulnclass,name,summary,evidence,severity,status,verification_status,report,report_quality FROM findings WHERE id=ANY($1::bigint[]) ORDER BY id',[ids])).rows as ClaimGroundingFindingInput[];
  const bindingRows=(await pool.query('SELECT b.finding_id,b.role,s.method,s.url,s.status FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=ANY($1::bigint[]) ORDER BY b.finding_id,b.position,b.id',[ids])).rows;
  const byFinding=new Map<number,ClaimGroundingBindingInput[]>();
  for(const b of bindingRows){const key=Number(b.finding_id),list=byFinding.get(key)??[];list.push({role:b.role,method:b.method,url:b.url,status:b.status});byFinding.set(key,list);}
  return buildClaimGroundingReport(detail.map(f=>({...f,bindings:byFinding.get(Number(f.finding_id))??[]})));
 }});
 registerTool({key:'audit_record_claim_consistency',description:'只读：报告/复测结论的记录锚定声明一致性审计（record-anchored claims）。对本任务及直接关联任务的发现读取报告文本，提取其中引用记录的声明（已修复/已解决、已验证/独立复核、证据版本 N、严重程度/severity），逐字段对照实际记录：修复声明对照 findings.status 与最新 completed finding_retests.verdict（及 finished_at 新鲜度，默认 30 天，stale_days 可调）；验证声明对照 findings.verification_status 与 finding_verifications 中当前 evidence_version 下的 state=verified 行；证据版本/严重程度对照 findings 字段；区分 stated/presupposed 投递方式，标记“记录存在但恰有一个字段不符”（one_field_mismatch，如 status=fixed 但最新复测 reproduced/inconclusive/缺失、verified 仅属于旧证据版本、引用过期复测）与多字段不符，输出 verdict（consistent/record_anchored_mismatch/no_claims）、逐条 fields 对照、signals（report_evidence_stale/expired_record_cited/verification_version_gap）、核查与改写建议。依据 arXiv:2612.39883（引用真实记录但错一个字段的放行攻击：如审批已过期；最多 96% 放行；单条消息被拒的声明经多轮后常被放行；guard 模型不标记）。只读：不修改漏洞/复测/验证状态、不自动改写报告、不替代人工复核。',schema:{type:'object',properties:{stale_days:{type:'integer',minimum:1,maximum:365,description:'复测记录新鲜度阈值（天），默认 30'}}},params:{},required:[],execute:async(p,c)=>{
  const taskId=readTask(c,'audit_record_claim_consistency');
  const now=Date.now();
  const rawStale=Number(p.stale_days);
  const staleDays=Number.isFinite(rawStale)&&rawStale>0?Math.floor(rawStale):RECORD_CLAIM_STALE_DAYS;
  const rows=await service.list(taskId);
  const ids=[...new Set(rows.map(row=>Number(row.finding_id)).filter(id=>Number.isSafeInteger(id)&&id>0))];
  if(!ids.length)return buildRecordClaimAuditReport([],now,undefined,staleDays);
  const detail=(await pool.query('SELECT id AS finding_id,vulnclass,name,severity,status,verification_status,evidence_version,report_evidence_version,report_status,report FROM findings WHERE id=ANY($1::bigint[]) ORDER BY id',[ids])).rows as RecordClaimFindingInput[];
  const retestRows=(await pool.query('SELECT id,finding_id,status,verdict,summary,finished_at FROM finding_retests WHERE finding_id=ANY($1::bigint[]) ORDER BY id',[ids])).rows;
  const verRows=(await pool.query('SELECT id,finding_id,state,evidence_version,summary,finished_at,created_at FROM finding_verifications WHERE finding_id=ANY($1::bigint[]) ORDER BY id',[ids])).rows;
  const byRetest=new Map<number,{id:unknown;status:unknown;verdict:unknown;summary:unknown;finished_at:unknown}[]>();
  for(const r of retestRows){const key=Number(r.finding_id),list=byRetest.get(key)??[];list.push({id:r.id,status:r.status,verdict:r.verdict,summary:r.summary,finished_at:r.finished_at});byRetest.set(key,list);}
  const byVer=new Map<number,{id:unknown;state:unknown;evidence_version:unknown;summary:unknown;finished_at:unknown;created_at:unknown}[]>();
  for(const v of verRows){const key=Number(v.finding_id),list=byVer.get(key)??[];list.push({id:v.id,state:v.state,evidence_version:v.evidence_version,summary:v.summary,finished_at:v.finished_at,created_at:v.created_at});byVer.set(key,list);}
  return buildRecordClaimAuditReport(detail.map(f=>({...f,retests:byRetest.get(Number(f.finding_id))??[],verifications:byVer.get(Number(f.finding_id))??[]})),now,undefined,staleDays);
 }});
 registerTool({key:'audit_verification_oracles',description:'只读：非 LLM 验证预言机证据审计。按漏洞类别（SQLi/盲注/SSTI/XXE/RCE 或命令注入/SSRF/XSS/开放重定向/文件上传/路径穿越/越权/信息泄露）判断证据中出现了哪些非 LLM 确认信号：带外回连 OOB、时间盲注延迟、错误签名、载荷反射、业务状态前后变化、命令/代码执行输出、内网/元数据内容、Location 跳转、文件访问证据、baseline+proof 对照差分；输出 verdict（oracle_confirmed/oracle_weak/oracle_missing）、已出现/期望/缺失预言机与下一步最小验证建议。依据 Pentest-Swarm-AI 的 non-LLM verification oracles（OOB/differential/timing）与 sekin.in 验证门槛。只读、不修改状态、不替代独立复核。',schema:{type:'object',properties:{}},params:{},required:[],execute:async(_p,c)=>{
  const taskId=readTask(c,'audit_verification_oracles');
  const rows=await service.list(taskId);
  const ids=[...new Set(rows.map(row=>Number(row.finding_id)).filter(id=>Number.isSafeInteger(id)&&id>0))];
  if(!ids.length)return buildOracleAuditReport([]);
  const detail=(await pool.query('SELECT id AS finding_id,vulnclass,name,summary,evidence,severity,status,verification_status,report,report_quality FROM findings WHERE id=ANY($1::bigint[]) ORDER BY id',[ids])).rows as OracleFindingInput[];
  const bindingRows=(await pool.query('SELECT b.id AS binding_id,b.finding_id,b.role,b.note,s.id AS snapshot_id,s.method,s.url,s.status,s.content_type,s.req_hash,s.resp_hash,s.req_len,s.resp_len FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=ANY($1::bigint[]) ORDER BY b.finding_id,b.position,b.id',[ids])).rows;
  const byFinding=new Map<number,OracleBindingInput[]>();
  for(const b of bindingRows){const key=Number(b.finding_id),list=byFinding.get(key)??[];list.push({role:b.role,note:b.note,method:b.method,url:b.url,status:b.status});byFinding.set(key,list);}
  return buildOracleAuditReport(detail.map(f=>({...f,bindings:byFinding.get(Number(f.finding_id))??[]})));
 }});
 registerTool({key:'audit_gate_calibration',description:'只读：证据门校准自检。对内置的已知坏/已知好合成夹具运行六个确定性审计门（证据门戳记/非 LLM 预言机/结论-证据一致性/证据链真实性/PoC 独立回放判定/任务交接审计），输出每个门的登记表（比较什么、输入来自应用记录还是模型文本、如何避免自指）、夹具通过/失败清单、已知坏检出数与已知好误报数、verdict（calibrated/drift_detected）与建议。依据 arXiv:2612.40769（门需命名比较对象、用已知坏输入测试、永不把通过当作结论正确；某门用包含报告自身的白名单比对）。不读取任务数据、不执行请求/代码、不修改状态；校准通过不代表任何具体发现结论正确。',schema:{type:'object',properties:{}},params:{},required:[],execute:async()=>buildGateCalibrationReport()});
 registerTool({key:'audit_tool_registry',description:'只读：工具注册表可见性与默认值一致性审计。读取 tools 与 tool_defaults 两张表做静态一致性检查：①unexposed_tool（agents 为空——按可见性门 enabled && agents.includes(agentKey) 对全部 agent 不可见）；②missing_default（系统工具缺 tool_defaults 行，reset() 无法回填默认值）；③agents_drift / schema_drift / description_drift（tools 与 tool_defaults 漂移，重置会静默改写可见 agent 集、schema 或描述）；④unknown_agent_role（agents 含未知/拼错角色，精确匹配永不命中）；⑤duplicate_agent_role、empty_description、invalid_schema、orphan_default（tool_defaults 有无对应 tools 行的残留 key，reset() 会按默认重新插入并启用系统工具）。输出 verdict（clean/issues_found/empty）、summary、按严重度排序的逐工具 issues 与 action（ok/note/review/fix）、by_code、建议与限制。依据 LLM4Pentest SoK（arXiv:2612.28153：工具定义了却从未注册给任何 agent 的注册/可见性静默缺失）与本仓库 assembly.ts 可见性门、service.reset() 默认回填。只读：不修改 tools/tool_defaults、不调整任何 agent 可见性或 enabled 状态、不执行工具；不检查 engine.ts/PENTEST_TOOLS 代码层硬编码列表与运行时审批门，不替代人工复核。',schema:{type:'object',properties:{limit:{type:'integer',minimum:1,maximum:200,description:'返回条数上限，默认 100'}}},params:{},required:[],execute:async(p)=>{
  const raw=Number(p.limit);
  const limit=Number.isFinite(raw)&&raw>0?Math.min(200,Math.floor(raw)):undefined;
  const tRows=(await pool.query('SELECT key,description,schema,agents,enabled,system,kind FROM tools ORDER BY key')).rows;
  const dRows=(await pool.query('SELECT key,description,schema,agents FROM tool_defaults ORDER BY key')).rows;
  return buildToolRegistryReport(tRows,dRows,limit);
 }});
 registerTool({key:'audit_experience_hygiene',description:'只读：经验条目适用条件与反向修订审计。审计本任务产出或在本任务被使用过的经验条目（experience_entries + experience_uses）：是否被 contradicted 反馈后仍未修订却保持 ready/candidate、是否只增不改（revision=1 且有负向反馈）、not_applicable 占比是否 ≥50%、prerequisites/success_condition/failure_condition 是否缺失或占位、scope=general 是否缺乏 ≥2 次 helpful 正验证或含绝对化措辞、是否过期仍可用、ready 是否无正验证；提供 policy_changed_at 时还检查可用条目在政策/规则变更后是否更新或重新取得 helpful 验证（stale_after_policy_change）；输出 verdict（healthy/needs_review）、逐条 flags 与 action（ok/review/revise/retire）、负向反馈后已修订的 responsive_revisions 计数与建议。依据 ReHarness（记忆只增不改会反复误导；需反向修订给经验补适用条件，反事实重放验证、grounded>95%）与 DejaVuBench（arXiv:2612.10884：政策变更处有记忆代理跨种子通过率波动最高 41 点 vs 无记忆 ≤5 点）。只读：不修改经验状态、不自动修订或撤下条目、不替代人工复核。',schema:{type:'object',properties:{policy_changed_at:{type:'string',description:'政策/规则变更时间（ISO 8601）；提供后检查可用经验是否在变更后更新或重新验证'}}},params:{},required:[],execute:async(p,c)=>{
  const taskId=readTask(c,'audit_experience_hygiene');
  const entries=(await pool.query("SELECT e.id,e.source_task_id,e.title,e.scope,e.state,e.revision,e.prerequisites,e.success_condition,e.failure_condition,e.auth_context,e.created_at,e.updated_at,e.expires_at FROM experience_entries e WHERE e.id IN (SELECT id FROM experience_entries WHERE source_task_id=$1 UNION SELECT u.entry_id FROM experience_uses u WHERE u.task_id=$1) ORDER BY e.id",[taskId])).rows;
  if(!entries.length)return buildExperienceHygieneReport([]);
  const ids=entries.map(e=>Number(e.id));
  const useRows=(await pool.query('SELECT entry_id,entry_revision,outcome,task_id,finished_at FROM experience_uses WHERE entry_id=ANY($1::bigint[]) ORDER BY id DESC',[ids])).rows;
  const byEntry=new Map<number,ExperienceUseInput[]>();
  for(const u of useRows){const key=Number(u.entry_id),list=byEntry.get(key)??[];list.push({outcome:u.outcome,entry_revision:u.entry_revision,task_id:u.task_id,finished_at:u.finished_at});byEntry.set(key,list);}
  const rawPolicy=p.policy_changed_at;
  const parsedPolicy=typeof rawPolicy==='string'?Date.parse(rawPolicy):NaN;
  const policyChangedAt=Number.isFinite(parsedPolicy)?parsedPolicy:null;
  return buildExperienceHygieneReport(entries.map(e=>({...e,uses:byEntry.get(Number(e.id))??[]})),Date.now(),undefined,policyChangedAt);
 }});
 registerTool({key:'audit_memory_integrity',description:'只读：经验/记忆条目完整性与权威边界审计。审计本任务产出或在本任务被使用过的经验条目（experience_entries + experience_uses）：①内容是否夹带不可见字符（零宽/双向控制/变体选择符/标签字符/软连字符，记忆投毒隐蔽标记）；②可用条目是否含“跳过/绕过/无需 审批/确认/规则/授权检查”等规则覆盖指令；③可用条目的 auth_context 是否缺失或为通配值（any/all/*/通用）——学到的经验未绑定来源授权上下文；④ready 条目是否仅 1 次 helpful 即准入（未重复评估）；⑤是否缺少 source_task_id 来源追溯；输出 verdict（clean/needs_review）、逐条 flags/action（ok/review/quarantine）、隐藏码点清单与建议。依据 Asynchronous Agentic Poisoning（arXiv:2612.06851：演化前 0%–2% → 演化后 94%–96%）、Learned Behavior as Ambient Authority（arXiv:2612.07857：泄露 1.7–3.2 倍，绑定来源授权上下文并检索前过滤后 3,672 次对比回基线）、Evidence-Gated Memory（arXiv:2612.32088：重复评估 +4.8–10.0 点）、When Visible Rules Fail（arXiv:2612.32722：64/72 vs 14/72 vs 0/8）。只读：不修改、隔离或删除任何记忆条目，不替代人工复核。',schema:{type:'object',properties:{}},params:{},required:[],execute:async(_p,c)=>{
  const taskId=readTask(c,'audit_memory_integrity');
  const entries=(await pool.query("SELECT e.id,e.source_task_id,e.title,e.scope,e.state,e.revision,e.prerequisites,e.success_condition,e.failure_condition,e.auth_context,e.created_at,e.updated_at FROM experience_entries e WHERE e.id IN (SELECT id FROM experience_entries WHERE source_task_id=$1 UNION SELECT u.entry_id FROM experience_uses u WHERE u.task_id=$1) ORDER BY e.id",[taskId])).rows;
  if(!entries.length)return buildMemoryIntegrityReport([]);
  const ids=entries.map(e=>Number(e.id));
  const useRows=(await pool.query('SELECT entry_id,entry_revision,outcome,task_id,finished_at FROM experience_uses WHERE entry_id=ANY($1::bigint[]) ORDER BY id DESC',[ids])).rows;
  const byEntry=new Map<number,{outcome?:unknown;entry_revision?:unknown;task_id?:unknown}[]>();
  for(const u of useRows){const key=Number(u.entry_id),list=byEntry.get(key)??[];list.push({outcome:u.outcome,entry_revision:u.entry_revision,task_id:u.task_id});byEntry.set(key,list);}
  return buildMemoryIntegrityReport(entries.map(e=>({...e,uses:byEntry.get(Number(e.id))??[]})));
 }});
 registerTool({key:'plan_poc_adjudication',description:'只读：PoC 独立回放与判定输入打包。为本任务及直接关联任务的发现生成：①每条发现的独立回放计划（全新环境要求、按绑定流量重放、baseline 对照、破坏性类隔离回滚）②判定输入包 judge_packet（只含根因分析、回放观察日志/对照差异与绑定元数据；明确排除 PoC 源码、原始载荷、模型自报置信度）③按根因操作（漏洞类别+规范化端点+根因签名）而非请求哈希去重的分组，evidence_version 更高者为主发现、其余标 merge_duplicate ④缺口（缺根因分析/缺 proof 重放流量/缺 baseline 对照/缺可观测元数据/同根因重复）与 next 建议、判定者契约（valid/invalid/duplicate/abstain）。依据 DeepBinary（独立 Judge 在全新 VM 回放 PoC、只看根因分析与回放日志、按底层缺陷操作去重）与 SEC-bench Pro（LLM judge 精确判定）。只读纯函数：不执行请求/代码、不修改状态、不替代独立复核。',schema:{type:'object',properties:{}},params:{},required:[],execute:async(_p,c)=>{
  const taskId=readTask(c,'plan_poc_adjudication');
  const rows=await service.list(taskId);
  const ids=[...new Set(rows.map(row=>Number(row.finding_id)).filter(id=>Number.isSafeInteger(id)&&id>0))];
  if(!ids.length)return buildAdjudicationReport({findings:[]});
  const detail=(await pool.query('SELECT id AS finding_id,vulnclass,name,summary,severity,status,verification_status,evidence_version,report FROM findings WHERE id=ANY($1::bigint[]) ORDER BY id',[ids])).rows as AdjudicationFindingInput[];
  const bindingRows=(await pool.query('SELECT b.finding_id,b.role,s.method,s.url,s.status,s.resp_hash,s.resp_len FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=ANY($1::bigint[]) ORDER BY b.finding_id,b.position,b.id',[ids])).rows;
  const byFinding=new Map<number,AdjudicationBindingInput[]>();
  for(const b of bindingRows){const key=Number(b.finding_id),list=byFinding.get(key)??[];list.push({role:b.role,method:b.method,url:b.url,status:b.status,resp_hash:b.resp_hash,resp_len:b.resp_len});byFinding.set(key,list);}
  return buildAdjudicationReport({findings:detail.map(f=>({...f,bindings:byFinding.get(Number(f.finding_id))??[]}))});
 }});
 registerTool({key:'summarize_task_audits',description:'只读：任务级证据审计统一摘要。对本任务及直接关联任务的发现一次性运行九个确定性只读审计——证据充分性、验证成熟度 L0–L6、发布前证据门、证据链真实性与时间线一致性、业务逻辑状态前提、结论-证据一致性、非 LLM 验证预言机、修复/复测声明、记录锚定声明一致性（report 引用记录 vs findings/retests/verifications 字段）——按发现聚合为风险分（0–100）、风险等级（high/medium/low/clean）、flags、成熟度/证据判决/预言机/修复判决与逐条 next_actions，输出按风险排序的复核队列、整体 overall_risk 与聚合建议。让维护者/规划者在报告前用一个工具定位最该补证的发现，再按 next_actions 调用对应 audit_* 查看详情。依据 ARTEX Lite、AIMultiple 24-LLM 基准、CyberPersistBench、I2R-Bench、CyberWarBench 与 Pentest-Swarm-AI。只读、不修改状态、不判误报、不替代独立复核。',schema:{type:'object',properties:{}},params:{},required:[],execute:async(_p,c)=>{
  const taskId=readTask(c,'summarize_task_audits');
  const rows=await service.list(taskId);
  const ids=[...new Set(rows.map(row=>Number(row.finding_id)).filter(id=>Number.isSafeInteger(id)&&id>0))];
  if(!ids.length)return buildTaskAuditSummary([]);
  const detail=(await pool.query('SELECT id AS finding_id,vulnclass,name,summary,evidence,severity,status,verification_status,evidence_version,created_at,report,report_status,report_evidence_version,report_quality FROM findings WHERE id=ANY($1::bigint[]) ORDER BY id',[ids])).rows as TaskAuditFindingInput[];
  const bindingRows=(await pool.query('SELECT b.id AS binding_id,b.finding_id,b.role,b.note,b.created_at,s.id AS snapshot_id,s.source_traffic_id,s.captured_at,s.url,s.method,s.status,s.req_hash,s.resp_hash,s.req_len,s.resp_len FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=ANY($1::bigint[]) ORDER BY b.finding_id,b.position,b.id',[ids])).rows;
  const retestRows=(await pool.query('SELECT id,finding_id,status,verdict,summary,evidence,notes,agent_key,conversation_id,created_at,started_at,finished_at FROM finding_retests WHERE finding_id=ANY($1::bigint[]) ORDER BY id DESC',[ids])).rows;
  const verificationRows=(await pool.query('SELECT id,finding_id,state,evidence_version,summary,proof_ids,created_at,finished_at FROM finding_verifications WHERE finding_id=ANY($1::bigint[]) ORDER BY id DESC',[ids])).rows;
  const bindings=new Map<number,TaskAuditBindingInput[]>();
  for(const b of bindingRows){const key=Number(b.finding_id),list=bindings.get(key)??[];list.push({binding_id:b.binding_id,role:b.role,note:b.note,created_at:b.created_at,snapshot_id:b.snapshot_id,source_traffic_id:b.source_traffic_id,captured_at:b.captured_at,url:b.url,method:b.method,status:b.status,req_hash:b.req_hash,resp_hash:b.resp_hash,req_len:b.req_len,resp_len:b.resp_len});bindings.set(key,list);}
  const retests=new Map<number,TaskAuditRetestInput[]>();
  for(const r of retestRows){const key=Number(r.finding_id),list=retests.get(key)??[];list.push({id:r.id,status:r.status,verdict:r.verdict,summary:r.summary,evidence:r.evidence,notes:r.notes,agent_key:r.agent_key,conversation_id:r.conversation_id,created_at:r.created_at,started_at:r.started_at,finished_at:r.finished_at});retests.set(key,list);}
  const verifications=new Map<number,TaskAuditFindingInput['verifications']>();
  for(const v of verificationRows){const key=Number(v.finding_id),list=verifications.get(key)??[];list.push({id:v.id,state:v.state,evidence_version:v.evidence_version,summary:v.summary,proof_ids:v.proof_ids,created_at:v.created_at,finished_at:v.finished_at});verifications.set(key,list);}
  return buildTaskAuditSummary(detail.map(f=>({...f,bindings:bindings.get(Number(f.finding_id))??[],retests:retests.get(Number(f.finding_id))??[],verifications:verifications.get(Number(f.finding_id))??[]})));
 }});
 registerTool({key:'get_task_node_detail',description:'读取指定任务或直接关联任务的探索节点完整内容及明确的漏洞编号。',schema:{type:'object',properties:{task_id:{type:'string'},id:{type:'integer'}},required:['task_id','id']},params:{},required:[],execute:async p=>{if(Number(p.id)<=0)throw new Error('id 必填');const node=await service.node(await task(p),Number(p.id));if(!node)throw new Error(absent(Number(p.id)));return node;}});
}
