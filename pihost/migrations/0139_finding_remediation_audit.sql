-- Remediation claim audit over findings that are claimed fixed/resolved:
-- inspects remediation/retest text, retest history, independent verification and
-- credential-rotation evidence to separate root-cause fixes from temporary
-- mitigations (read-only file system, disabled endpoints, WAF blocks, deleted data).
-- Motivated by CyberWarBench (Thoughtful Lab, 2026-12-22): remediation replay only
-- checks whether the original PoC still succeeds; 93% of "blocked attack" runs
-- relied on workarounds (69% only made app files read-only), a helpdesk bug was
-- exploited in 83% of attacks but fixed in 5% of defense runs, and a leaked SSH
-- private key was never revoked. Read-only builtin tool; no rows are changed.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_remediation_claims','只读：审计本任务及直接关联任务中已声称修复/结案的漏洞，区分根因修复与临时缓解/绕行（只读文件系统、关闭入口、WAF 封禁、删除数据等），核对复测历史（是否仅重放原 PoC/同一路径、fixed 后是否又 reproduced）、独立复核与凭据轮换证据；输出 verdict（root_cause_verified/mitigation_only_risk/unverified_fix/claim_conflict）、警示与下一步核对项。依据 CyberWarBench：修复回放只检查原 PoC、93% 的“阻止攻击”依赖绕行。不修改漏洞/复测状态，不自动重开漏洞，不替代独立复测与人工复核。','{"type":"object","properties":{}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_remediation_claims' AND system ON CONFLICT(key) DO NOTHING;
