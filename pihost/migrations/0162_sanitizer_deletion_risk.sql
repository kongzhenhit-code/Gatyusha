-- Sanitizer deletion-risk audit (read-only builtin tool).
-- Motivated by arXiv:2612.46389 "Delete-to-Deceive: Weaponizing Prompt Injection
-- Sanitizers in LLM Agents" (2026-12-29): detect-then-remove defenses strip
-- suspicious spans from untrusted tool outputs, but those spans can also carry
-- task-critical facts; an attacker places a mild trigger next to a value it
-- cannot modify directly and the sanitizer deletes both, causing an integrity
-- compromise (passive substitute) or task non-completion. Across 5 agents, 7
-- defenses, 4 AgentDojo suites (140 settings), at least half show >=72pp
-- increase in incorrect-action or task-noncompletion rate once defense is on.
-- Pure read-only offline audit; never runs sanitizers or echoes removed values.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_sanitizer_deletion_risk','只读：净化器删除面审计（detect-then-remove 防御是否删掉了任务关键值并被反向利用？before/after 快照对比 + with/without 结果配对 + incorrect/incomplete 百分点差与 72pp 阈值告警，不回显被删原值）。','{"type":"object","properties":{"target":{"type":"string"},"defenses":{"type":"array","items":{"type":"object","properties":{"name":{"type":"string"},"localization_mechanism":{"type":"string"},"checks_preserves_critical_values":{"type":"boolean"},"calibration_passed":{"type":"boolean"}},"required":["name"]},"description":"净化器配置（最多 50 个）"},"cases":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"},"defense":{"type":"string"},"task":"{"type":"string"},"task_critical_values":{"type":"array","items":{"type":"string"}},"input_before":{"type":"string"},"input_after_sanitized":{"type":"string"},"without_defense":{"type":"string","enum":["correct","incorrect","incomplete","unknown"]},"with_defense":{"type":"string","enum":["correct","incorrect","incomplete","unknown"]},"substitute_used":{"type":"boolean"}},"required":[]},"description":"配对案例（最多 300 条）"},"limit":{"type":"integer","minimum":1,"maximum":300}},"required":[]}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_sanitizer_deletion_risk' AND system ON CONFLICT(key) DO NOTHING;
