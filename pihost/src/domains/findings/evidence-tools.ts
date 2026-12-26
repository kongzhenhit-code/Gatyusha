import {registerTool,getTool} from '../tools/gate.ts';
import {EvidenceStore,trafficSummary} from './evidence.ts';
import {goUTF8} from './utf8.ts';
import {buildTrafficDiffReport,TRAFFIC_DIFF_BODY_LIMIT,type TrafficDiffBindingInput} from './traffic-diff.ts';
import metadata from './evidence-metadata.json' with {type:'json'};
export const EVIDENCE_TOOLS=['get_finding_traffic','bind_finding_traffic','update_finding_report','diff_finding_traffic'];
const str={type:'string'},integer={type:'integer'},ref={type:'object',properties:{traffic_id:str,role:str,note:str},required:['traffic_id']};
export function registerEvidenceTools(store:EvidenceStore){
 const access=async(id:number,task:number|undefined,write:boolean)=>{if(!Number.isSafeInteger(id)||id<=0)throw new Error('finding_id 必须为独立漏洞记录 ID；不是探索节点 ID');const error=await store.access(id,task,write);if(error)throw new Error(error==='finding not found'?`漏洞不存在：finding_id=${id}。证据工具使用独立漏洞记录 ID，请从 list_task_findings / get_task_node_detail 的 finding_id 字段读取；不要传 id / finding_node_id`:error==='finding not available in task context'?'当前任务不可读取该漏洞':error.startsWith('继承')?'继承漏洞的流量证据只读，请到来源任务修改':error);};
 registerTool({key:'get_finding_traffic',description:'读取漏洞已绑定的真实流量证据，不依赖捕获开关。finding_id 使用独立漏洞记录 ID；先获取清单及 version，再按 binding_id、side、offset 分段读取，写报告时提交实际读取的 evidence_version。',params:{},required:[],schema:{type:'object',properties:{finding_id:str,binding_id:str,side:str,offset:integer,length:integer},required:['finding_id']},execute:async(p,ctx)=>{const id=Number(p.finding_id);await access(id,ctx.taskId,false);if(p.binding_id===undefined)return trafficSummary(await store.list(id));const bid=Number(p.binding_id),side=String(p.side||'response'),b=await store.binding(id,bid);return{binding_id:String(bid),head:side==='request'?b.snapshot.req_head??'':b.snapshot.resp_head??'',body:store.preview(b.snapshot,side,Number(p.offset)||0,Number(p.length)||0)};}});
 registerTool({key:'bind_finding_traffic',description:'为已登记漏洞补绑经核实的真实 HTTP 流量。finding_id 使用独立漏洞记录 ID；不要传探索节点 ID。同批引用全部成功或全部失败，重复引用不覆盖已有说明。补绑会使已有报告标记待更新；不要为补包重新探测或重复创建漏洞。',params:{},required:[],schema:{type:'object',properties:{finding_id:str,traffic_refs:{type:'array',items:ref}},required:['finding_id','traffic_refs']},execute:async(p,ctx)=>{if((await store.pool.query("SELECT value FROM app_settings WHERE key='settings.agent_traffic_binding'")).rows[0]?.value!=='true')throw new Error('Agent 自动绑定流量已关闭；请在系统设置开启，或使用页面人工绑定。');const id=Number(p.finding_id);await access(id,ctx.taskId,true);if(!Array.isArray(p.traffic_refs)||!p.traffic_refs.length)throw new Error('补绑需要至少一条已核实的 traffic_refs；无流量无需调用此工具');return trafficSummary(await store.bind(id,p.traffic_refs));}});
 registerTool({key:'diff_finding_traffic',description:'只读：对某漏洞已绑定的 baseline 与 proof/verification 流量做结构化差分（状态码/长度/请求头名/JSON 字段/文本行），输出 verdict（differential_observed/no_meaningful_difference/missing_baseline/missing_proof/no_bindings/inconclusive）、风险提示与最小对照建议；不展示 Authorization/Cookie/token 等敏感值，不修改证据或状态。finding_id 使用独立漏洞记录 ID。',params:{},required:[],schema:{type:'object',properties:{finding_id:str,baseline_binding_id:str,proof_binding_id:str},required:['finding_id']},execute:async(p,ctx)=>{
  const id=Number(p.finding_id);await access(id,ctx.taskId,false);
  const meta=(await store.pool.query('SELECT vulnclass,name,summary FROM findings WHERE id=$1',[id])).rows[0]??{};
  const traffic=await store.list(id);
  const wantedBase=p.baseline_binding_id==null?undefined:String(p.baseline_binding_id),wantedProof=p.proof_binding_id==null?undefined:String(p.proof_binding_id);
  if(wantedBase&&!traffic.bindings.some(b=>String(b.id)===wantedBase))throw new Error('流量证据不存在: baseline_binding_id='+wantedBase);
  if(wantedProof&&!traffic.bindings.some(b=>String(b.id)===wantedProof))throw new Error('流量证据不存在: proof_binding_id='+wantedProof);
  const firstBaseline=traffic.bindings.find(b=>b.role==='baseline')?.id,firstProof=traffic.bindings.find(b=>b.role==='proof')?.id??traffic.bindings.find(b=>b.role==='verification')?.id;
  const bodyIds=new Set([wantedBase??firstBaseline,wantedProof??firstProof].filter((v):v is string=>typeof v==='string'&&v!=='').map(String));
  const cap=TRAFFIC_DIFF_BODY_LIMIT;
  const read=(snap:Parameters<EvidenceStore['body']>[0],side:'request'|'response')=>{const buf=store.body(snap,side),slice=buf.subarray(0,Math.min(buf.length,cap)),binary=slice.includes(0);return{body:binary?'':goUTF8(slice),truncated:buf.length>cap,binary};};
  const bindings:TrafficDiffBindingInput[]=traffic.bindings.map(b=>{
    const sample:TrafficDiffBindingInput={binding_id:String(b.id),role:b.role,note:b.note,snapshot:b.snapshot};
    if(bodyIds.has(String(b.id))){const req=read(b.snapshot,'request'),resp=read(b.snapshot,'response');sample.req_body=req.body;sample.resp_body=resp.body;sample.req_truncated=req.truncated;sample.resp_truncated=resp.truncated;sample.req_binary=req.binary;sample.resp_binary=resp.binary;}
    return sample;
  });
  return buildTrafficDiffReport({finding_id:id,vulnclass:meta.vulnclass,name:meta.name,summary:meta.summary,bindings,baseline_binding_id:wantedBase,proof_binding_id:wantedProof});
}});
 registerTool({key:'update_finding_report',description:'为已登记的漏洞写入/更新【详细报告】(Markdown 全文,整段覆盖旧内容)。finding_id 传探索节点 ID，evidence_version 使用实际读取的证据版本。',params:{},required:[],schema:{type:'object',properties:{finding_id:integer,report:str,evidence_version:integer},required:['finding_id','report']},execute:async p=>{const node=Number(p.finding_id);if(!Number.isSafeInteger(node)||node<=0)throw new Error('finding_id 无效');const report=String(p.report??''),n=await store.updateReport(node,report,p.evidence_version===undefined?undefined:Number(p.evidence_version));if(!n)throw new Error(`未找到 finding_id=${node} 对应的漏洞记录(先用 report_finding 登记)`);return`finding ${node} report updated (${Buffer.byteLength(report)} chars)`;}});
 for(const seed of metadata){const tool=getTool(seed.key)!;registerTool({...tool,description:seed.description,schema:seed.schema});}
}
export async function seedEvidenceTools(store:EvidenceStore){for(const seed of metadata)await store.pool.query('INSERT INTO tools(key,system,description,schema,agents,kind) VALUES($1,TRUE,$2,$3::jsonb,$4::jsonb,\'builtin\') ON CONFLICT(key) DO NOTHING',[seed.key,seed.description,JSON.stringify(seed.schema),JSON.stringify(seed.agents)]);}
