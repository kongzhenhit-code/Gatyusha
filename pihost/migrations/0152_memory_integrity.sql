-- Memory integrity audit (read-only builtin tool).
-- Audits experience_entries produced by the task or used in the task, with
-- their experience_uses: invisible/zero-width/variation-selector/tag markers
-- hidden in memory content, rule-override instructions ("skip approval",
-- "ignore rules"), missing or wildcard auth_context (ambient authority),
-- ready entries admitted on a single helpful evaluation, and missing
-- source_task_id provenance. Motivated by Asynchronous Agentic Poisoning
-- (arXiv:2612.06851), Learned Behavior as Ambient Authority (arXiv:2612.07857),
-- Evidence-Gated Memory (arXiv:2612.32088), When Visible Rules Fail
-- (arXiv:2612.32722). Pure read-only; never edits, quarantines or deletes
-- memory entries.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_memory_integrity','只读：经验/记忆条目完整性与权威边界审计（不可见标记、规则覆盖指令、授权上下文缺失/通配、单次评估准入、来源追溯）；不修改或隔离任何条目。','{"type":"object","properties":{}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_memory_integrity' AND system ON CONFLICT(key) DO NOTHING;
