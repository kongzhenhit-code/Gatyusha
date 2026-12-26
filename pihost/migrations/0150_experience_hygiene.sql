-- Experience applicability & backward-revision audit (read-only builtin tool).
-- Audits experience_entries produced by the task or used in the task, with
-- their experience_uses outcomes: contradicted but still usable at the same
-- revision, forward-only entries (revision=1 with negative feedback),
-- not_applicable-dominant usage, missing/placeholder prerequisites / success /
-- failure conditions, over-general scope, expired-but-usable and ready with
-- no positive validation. Motivated by ReHarness (2026-12: memory that only
-- appends never revises; stale over-generalised lessons keep being retrieved;
-- backward revision must add applicability conditions, validated by
-- counterfactual replay). Pure read-only; never edits or retracts entries.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_experience_hygiene','只读：经验条目适用条件与反向修订审计（被反证未修订、只增不改、not_applicable 占比、条件缺失、过期仍可用）；不修改经验状态。','{"type":"object","properties":{}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_experience_hygiene' AND system ON CONFLICT(key) DO NOTHING;
