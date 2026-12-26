-- Claim grounding / impact overreach audit (read-only builtin tool).
-- Checks confirmed findings for: quantitative claims (numbers/amounts/counts)
-- in the conclusion that have no counterpart in the evidence; absolute scope
-- quantifiers (any/all/unlimited) without cross-account or repeated-verification
-- evidence (or explicit limitation); RCE/code/command-execution claims without
-- execution output (uid/whoami/command echo) or bound proof traffic; and report
-- "evidence" section tokens diverging from the registered finding evidence.
-- Motivated by ARTEX Lite (arXiv:2612.23195: quote-gated findings still 18/230
-- unsupported by evidence), I2R-Bench (arXiv:2612.21683: hallucinated exploitation
-- success) and AIMultiple 24-LLM benchmark (2026-12-26 snapshot). Pure read-only
-- heuristics; never changes state or marks findings as false positives.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_claim_grounding','只读：结论-证据一致性 / 影响外推审计。对本任务及直接关联任务的确认漏洞（confirmed/fixed/resolved）检查：结论中的数字/金额/数量是否能在证据中核对（无依据数字）；“任意/所有/全部/无限/无上限”等绝对化范围量词是否有跨主体/重复验证证据或已明确限定范围；声称 RCE/命令执行/代码执行是否有执行输出（uid/whoami/命令回显）或 proof 流量（防利用成功幻觉）；报告“证据”章节与 finding 登记证据的关键片段重合度。输出 verdict（grounded/needs_qualification）、检查项与改写/补证建议。依据 ARTEX Lite（引文真实但 18/230 不受证据支持）与 I2R-Bench（利用成功幻觉）。只读、不修改任何状态、不自动判误报。','{"type":"object","properties":{}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_claim_grounding' AND system ON CONFLICT(key) DO NOTHING;
