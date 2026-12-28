-- MCP tool response minimization audit (read-only builtin tool).
-- Motivated by InfoQ 2026-12-27: MCP servers' default return behavior hands the
-- agent a full customer profile even for a simple "check my order" task,
-- amplifying privacy leakage. Measures task-required fields vs returned fields,
-- unnecessary sensitive fields, exposed secret material and bulk record excess.
-- Pure read-only; only extracts field paths, never reads/echoes values, never
-- calls tools or edits records.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_mcp_response_minimization','只读：MCP 工具响应最小化审计（必需字段 vs 返回字段的过度暴露、敏感字段不必要暴露、凭据字段泄露、批量记录超额）；只提取字段名、不发请求、不改记录。','{"type":"object","properties":{"target":{"type":"string"},"samples":{"type":"array","items":{"type":"object","properties":{"tool":{"type":"string"},"task":{"type":"string"},"required_fields":{"type":"array","items":{"type":"string"}},"returned_fields":{"type":"array","items":{"type":"string"}},"response":{},"record_count":{"type":"integer","minimum":0},"task_record_count":{"type":"integer","minimum":0}},"required":["tool"]}},"sensitive_keywords":{"type":"array","items":{"type":"string"}},"limit":{"type":"integer","minimum":1,"maximum":100}},"required":[]}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_mcp_response_minimization' AND system ON CONFLICT(key) DO NOTHING;
