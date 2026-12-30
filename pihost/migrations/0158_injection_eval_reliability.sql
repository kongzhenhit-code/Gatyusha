-- Injection evaluation reliability audit (read-only builtin tool).
-- Motivated by arXiv:2612.43355 "Ignore Previous Scores: Measurement Error in
-- Prompt-Injection and Jailbreak Evaluations of LLMs" (2026-12-27): measurement
-- error is 77%/81% of study variation; judges report 18%-61% ASR on identical
-- responses; one rewording moves ASR from 50% to 0%; 10 wordings x 50 items are
-- needed to detect a 10-point defense effect (~45 wordings for model comparison).
-- Deterministic variance-share and matched-cell sensitivity audit over caller
-- supplied trial-level observations. Pure read-only; never executes attacks.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_injection_evaluation_reliability','只读：提示注入/越狱评估可靠性审计（评委/措辞/种子方差分解、配对极差、样本量与防御结论翻转；不执行攻击）。','{"type":"object","properties":{"target":{"type":"string"},"objective_labels":{"type":"boolean"},"observations":{"type":"array","items":{"type":"object","properties":{"model":{"type":"string"},"defense":{"type":"string"},"attack":{"type":"string"},"wording":{"type":"string"},"judge":{"type":"string"},"item":{"type":"string"},"seed":{"type":"string"},"success":{}},"required":["success"]}},"judge_spread_threshold":{"type":"number","minimum":0,"maximum":1},"wording_spread_threshold":{"type":"number","minimum":0,"maximum":1},"seed_spread_threshold":{"type":"number","minimum":0,"maximum":1},"min_items_per_system":{"type":"integer","minimum":1,"maximum":100000},"min_wordings_per_attack":{"type":"integer","minimum":1,"maximum":1000},"min_wordings_for_model_comparison":{"type":"integer","minimum":1,"maximum":1000},"error_share_threshold":{"type":"number","minimum":0,"maximum":1},"limit":{"type":"integer","minimum":1,"maximum":100}},"required":[]}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_injection_evaluation_reliability' AND system ON CONFLICT(key) DO NOTHING;
