-- Tool registry visibility & default consistency audit (read-only builtin tool).
-- Checks tools vs tool_defaults statically: empty agents (never visible through
-- assembly.ts gate `enabled && agents.includes(agentKey)`), missing defaults
-- (service.reset() cannot restore), agents/schema/description drift between the
-- two tables, unknown/duplicated agent roles, empty descriptions, non-object
-- schemas, and orphan defaults that reset() would re-insert as enabled system
-- tools. Motivated by LLM4Pentest SoK (arXiv:2612.28153: tools defined but
-- never registered to any agent). Pure read-only; never edits tools or bindings.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_tool_registry','只读：工具注册表可见性与默认值一致性审计（agents 为空不可见、缺 tool_defaults、tools/tool_defaults 漂移、未知角色、空描述、非法 schema、孤儿默认行）；不修改注册表或可见性。','{"type":"object","properties":{"limit":{"type":"integer","minimum":1,"maximum":200,"description":"返回条数上限，默认 100"}}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_tool_registry' AND system ON CONFLICT(key) DO NOTHING;
