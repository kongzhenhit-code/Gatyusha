-- Verification maturity ladder (L0-L6) over confirmed findings: combines the
-- deterministic evidence audit signals (observed/reproducible/differential),
-- independent verification status and finding_retests history (reproduced/fixed).
-- Motivated by CyberPersistBench (arXiv:2609.36573: segmented verifiable levels,
-- L1->L2 gap), KTH/FOI baseline (arXiv:2612.08464), LLM4Pentest SoK
-- (arXiv:2612.28153) and AIMultiple 24-LLM benchmark. Read-only builtin tool;
-- no finding, verification or retest rows are changed.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('assess_verification_maturity','只读：按验证成熟度阶梯 L0–L6 汇总本任务及直接关联任务确认漏洞：L0 仅声明 → L1 有观察输出 → L2 可复现 → L3 有对照差分 → L4 独立复核 verified（认证/授权类必须先有对照差分）→ L5 至少一次独立复测 reproduced → L6 至少两次独立复测 reproduced；同时给出修复确认、下一等级缺口、风险排序与报告就绪度建议。不修改漏洞/复核/复测状态，不替代独立复核。','{"type":"object","properties":{}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='assess_verification_maturity' AND system ON CONFLICT(key) DO NOTHING;
