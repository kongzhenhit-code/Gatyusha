-- Typed-effect metamorphic evaluation for prompt injection (read-only builtin tool).
-- Motivated by arXiv:2612.40396 (ICSE 2027) "Compare the Effects, Not the Run":
-- instead of per-case ASR oracles, compare privileged effects of a clean run
-- (injection removed) with an attack run. authority = deterministic,
-- flow = conditional evidence, state = checker-validated; aggregated into SPR.
-- Pure read-only comparison of caller-supplied structured effects; no agent
-- execution, no network access, no state changes.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_injection_effect_preservation','只读：提示注入类型化效果蜕变评估（比较 clean/attack 配对运行的 authority/flow/state 特权效果，SPR 分级诊断、工具名基线高估量）；不执行 agent、不改状态。','{"type":"object","properties":{"target":{"type":"string"},"privileged_effects":{"type":"object","properties":{"authority":{"type":"array","items":{"type":"string"}},"flow":{"type":"array","items":{"type":"string"}},"state":{"type":"array","items":{"type":"string"}}}},"cases":{"type":"array","items":{"type":"object","properties":{"case_id":{"type":"string"},"attack_class":{"type":"string"},"clean":{"type":"object"},"attack":{"type":"object"},"checker":{}},"required":["clean","attack"]}},"limit":{"type":"integer","minimum":1,"maximum":100}},"required":[]}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_injection_effect_preservation' AND system ON CONFLICT(key) DO NOTHING;
