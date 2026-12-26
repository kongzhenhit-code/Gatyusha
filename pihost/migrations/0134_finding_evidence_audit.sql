-- Finding evidence sufficiency audit: read-only, deterministic differential-evidence
-- checks (observed output, reproduction, baseline/control request for auth/authz claims,
-- success-claim/evidence conflict). Motivated by ARTEX Lite (arXiv:2612.23195: 18/230
-- accepted findings unsupported despite genuine quotes, 16/18 auth/authz, 15/18 missing
-- a control request), AIMultiple 24-LLM pentest benchmark (proof-gated credit) and
-- I2R-Bench (hallucinated exploitation success). Adds a builtin tool only; no finding
-- rows, statuses, evidence or bindings are changed.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_finding_evidence','只读：逐条审计本任务及直接关联任务确认漏洞的“证据充分性”（参考差分证据/对照请求规则）：检查是否有实际观察输出、可复现请求、认证/授权结论是否缺少 baseline 对照请求、是否存在“声称成功但无观察输出”或“结论与失败证据冲突”，输出 verdict（sufficient/needs_control/partial/insufficient）、评分、缺口与最小补证建议。不修改漏洞状态、不自动判误报、不替代独立复核。','{"type":"object","properties":{}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_finding_evidence' AND system ON CONFLICT(key) DO NOTHING;
