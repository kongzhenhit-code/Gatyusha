-- Task-level evidence audit summary (read-only builtin tool).
-- Runs the eight deterministic read-only audits (evidence sufficiency, maturity
-- L0-L6, publication readiness gate, evidence authenticity/timeline, business
-- logic preconditions, claim grounding, non-LLM verification oracles and
-- remediation claims) over a task's findings and aggregates them into a
-- per-finding risk score (0-100), flags, prioritized review queue and
-- next_actions. Motivated by ARTEX Lite (arXiv:2612.23195), AIMultiple 24-LLM
-- benchmark (2026-12-26), CyberPersistBench (arXiv:2609.36573), I2R-Bench
-- (arXiv:2612.21683), CyberWarBench (2026-12-22) and Pentest-Swarm-AI (non-LLM
-- verification oracles). Pure read-only; never changes state or replaces review.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('summarize_task_audits','只读：任务级证据审计统一摘要。对任务发现运行八个确定性只读审计并聚合为风险分（0–100）、flags、优先级复核队列与 next_actions；不修改状态、不替代独立复核。','{"type":"object","properties":{}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='summarize_task_audits' AND system ON CONFLICT(key) DO NOTHING;
