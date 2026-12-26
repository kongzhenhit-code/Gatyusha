-- Finding family clustering: read-only, deterministic duplicate-candidate
-- suggestions for confirmed findings. Motivated by the 2026-12-26 nine-tool
-- benchmark (repeated same-family findings inflated Gatyusha to 278M tokens),
-- LLM4Pentest SoK (arXiv:2612.28153) and I2R-Bench (arXiv:2612.21683).
-- Adds a builtin tool only; no finding rows, statuses or evidence are changed.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('list_finding_families','只读：按同类（CWE/别名）、名称/摘要相似度、共享端点模式与根因词，对本任务及直接关联任务的确认漏洞做保守的“同族”聚类，返回代表、重复候选与理由，用于避免同族漏洞被重复验证/重复上报。不修改漏洞状态，不替代独立复核。','{"type":"object","properties":{}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='list_finding_families' AND system ON CONFLICT(key) DO NOTHING;
