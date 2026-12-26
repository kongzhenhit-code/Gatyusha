-- Evidence authenticity / timeline audit (read-only builtin tool).
-- Consumes binding snapshot metadata (hashes, timestamps, roles), retest records
-- and verification records to flag anti-forgery anomalies: binding created before
-- traffic capture, future timestamps, reversed retest times, retest conclusions
-- without evidence/independent conversation/duplicated text, identical baseline
-- vs proof hashes, proof evidence reused across findings, and verified status not
-- backed by a verification record for the current evidence_version.
-- Motivated by arXiv:2612.35982 (evidence-checklist filtering), AIMultiple 24-LLM
-- benchmark (proof-gated scoring), CyberWarBench (2026-12-22) and ARTEX Lite
-- (arXiv:2612.23195). Pure read-only analysis over metadata; never reads traffic
-- bodies, never modifies records, never marks findings as false positives.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_evidence_authenticity','只读：证据链防伪造/时间线一致性审计。对本任务及直接关联任务确认漏洞检查：绑定时间早于流量捕获时间、未来时间戳、复测完成早于开始、复测结论缺证据/缺独立会话/证据文本重复/agent_key 非 retester、baseline 与 proof 请求/响应哈希完全相同（无差异对照）、同一 proof 快照或响应哈希被复用到多个漏洞、verification_status=verified 但复核记录缺失或针对旧证据版本。输出每条发现 verdict（intact/review）、异常项与依据；不读取流量正文、不修改任何记录、不自动判误报。','{"type":"object","properties":{}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_evidence_authenticity' AND system ON CONFLICT(key) DO NOTHING;
