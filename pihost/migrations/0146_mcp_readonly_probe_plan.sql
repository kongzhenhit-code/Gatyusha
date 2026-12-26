-- Minimal read-only MCP probe plan generator (read-only builtin tool).
-- Turns a caller-supplied tools/list observation into: canonical baseline
-- SHA-256 + per-tool fingerprints (drift detection), an unauthenticated vs
-- authenticated read-only auth comparison matrix, read-only probe items, and
-- safety boundaries that exclude every mutating/unknown tool. Motivated by
-- Google Agent Mesh CVE cluster (2026-12-23: header/body tool policy mismatch),
-- IBM ContextForge cross-tenant advisories (2026-12-23) and FoFBench
-- (arXiv:2612.40708: environment reachability decides boundary violations).
-- Pure read-only template generation; never connects to targets or sends probes.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('plan_mcp_readonly_probes','只读：MCP 授权内最小只读探测模板（tools/list 基线哈希与漂移、认证对照矩阵、只读探测项、写工具排除）。','{"type":"object","properties":{}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='plan_mcp_readonly_probes' AND system ON CONFLICT(key) DO NOTHING;
