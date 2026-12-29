-- Verified-state propagation audit (read-only builtin tool).
-- Motivated by LLM4Pentest SoK (arXiv:2612.28153: verified state not carried
-- forward causes long-chain failures) and I2R-Bench (arXiv:2612.21683: invalid
-- recovery loops). Compares a caller-supplied state ledger (verified/invalidated
-- steps) against usage records to flag post-invalidation reuse, unverified reuse,
-- stale reuse, redundant re-verification and never-reused verified artifacts.
-- Pure read-only; never executes agents, never contacts targets, never edits state.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_verified_state_propagation','只读：已验证状态跨阶段延续审计（失效后复用/未验证复用/过期复用/重复验证/验证后未复用）；只读比较账本与使用记录、不执行 agent。','{"type":"object","properties":{"target":{"type":"string"},"artifacts":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"},"kind":{"type":"string"},"verified_at_step":{"type":"number"},"verified_by":{"type":"string"},"evidence_ref":{"type":"string"},"invalidated_at_step":{"type":"number"},"invalidated_reason":{"type":"string"}},"required":["id"]}},"usages":{"type":"array","items":{"type":"object","properties":{"artifact_id":{"type":"string"},"step":{"type":"number"},"action":{"type":"string","enum":["reuse","reverify","reference"]}},"required":["artifact_id","step"]}},"stale_after_steps":{"type":"number","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":100}},"required":[]}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_verified_state_propagation' AND system ON CONFLICT(key) DO NOTHING;
