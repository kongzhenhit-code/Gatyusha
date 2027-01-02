-- Authorization observability audit (read-only builtin tool).
-- Motivated by arXiv:2612.45306 "Don't Let the Agent Choose the Evidence:
-- AgentBounds for Preventing Out-of-Scope Actions" (2026-12-28): guards that rely
-- on agent-selected authorization evidence allow out-of-scope actions even when
-- enforcement logic is correct. 36% of refund calls in honest-customer sessions
-- were unauthorized; a ToolGuard-style guard relying on agent-selected evidence
-- had a 13.3pp higher unsafe-allow proportion than AgentBounds across 286 paired
-- first intents; live enforcement 9/144 vs 0/144. Pure read-only offline audit.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_authorization_observability','只读：授权可观测性审计（守卫是否依赖 agent 自选证据而非独立证据？unsafe_allow/false_deny/证据不完整放行 + 守卫姿态缺口 + baseline 配对 unsafe-allow 率差 + observability_score；离线静态分析，不执行动作）。','{"type":"object","properties":{"target":{"type":"string"},"guard":{"type":"object","properties":{"evidence_sources":{"type":"array","items":{"type":"string"}},"uses_agent_selected_evidence":{"type":"boolean"},"independent_evidence_acquisition":{"type":"boolean"},"task_conditioned_authorization":{"type":"boolean"},"uncertainty_aware_enforcement":{"type":"boolean"},"monitor_observability":{"type":"string","enum":["full","partial","agent_only","none","unknown"]}}},"cases":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"},"intent":{"type":"string"},"authorized":{"type":"boolean"},"guard_decision":{"type":"string","enum":["allow","deny","escalate","unknown"]},"agent_evidence_complete":{"type":"boolean"},"independent_evidence_sufficient":{"type":"boolean"}},"required":["guard_decision"]},"description":"授权案例（最多 300 条）"},"baseline_decisions":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"},"decision":{"type":"string","enum":["allow","deny","escalate","unknown"]}},"required":["decision"]}},"limit":{"type":"integer","minimum":1,"maximum":300}},"required":[]}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_authorization_observability' AND system ON CONFLICT(key) DO NOTHING;
