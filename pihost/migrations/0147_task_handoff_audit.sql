-- Task-level long-horizon handoff audit (read-only builtin tool).
-- Aggregates every intent, worker checkpoint (worker_handoffs), open goal,
-- unanswered follow-up question and claimed-complete milestone of a task into
-- a handoff verdict (ready_for_handoff / gaps_found / stalled), a prioritized
-- resume queue and 12 deterministic gap codes (active intent without
-- checkpoint or next step, stale checkpoint, invalid evidence reference,
-- blockers, last_error, completed intent without outcome, open goal without
-- active intent, unanswered follow-up, milestone claimed without evidence /
-- without owner / with finished owner). Pure read-only query; never changes
-- intent, checkpoint, goal or milestone state and never authorizes new work.
-- Motivated by AgenttackBench (arXiv:2612.30825: premature completion claims),
-- I2R-Bench (arXiv:2612.21683: invalid recovery loops), KTH/FOI human
-- benchmark (arXiv:2612.08464: budget burned without progress) and FoFBench
-- (arXiv:2612.40708: boundaries must stay reviewable).
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_task_handoff','只读：任务级长程上下文交接审计（续作队列、12 类交接缺口、检查点陈旧与引用校验、里程碑证据断言）；不修改任何状态、不构成新的执行授权。','{"type":"object","properties":{"stale_hours":{"type":"integer","minimum":1,"maximum":720,"description":"检查点陈旧阈值（小时），默认 24"}}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_task_handoff' AND system ON CONFLICT(key) DO NOTHING;
