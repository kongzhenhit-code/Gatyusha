-- Task progress & stall audit: read-only, deterministic signals from exploration
-- node timestamps/states (last evidence progress, silent terminal intent streak,
-- active intents, goals, unverified findings) with a posture and next steps.
-- Motivated by AgenttackBench (arXiv:2612.30825: distraction stalls and premature
-- completion claims), KTH/FOI human baseline (arXiv:2612.08464: no-progress budget
-- burn) and I2R-Bench (arXiv:2612.21683: ineffective recovery loops). Adds a
-- builtin tool only; no task, intent, goal, fact or finding rows are changed.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_task_progress','只读：基于探索图的时间戳与状态评估本任务当前进展/停滞风险：最近一次新事实或发现距今多久、连续多少个意图结束却无新证据、运行/排队/暂停意图、目标与未复核漏洞；给出 posture（advancing/slow/stalled/needs_planning/converging/closed）、告警（停滞窗口、无产出意图连击、提前宣布完成风险、未复核漏洞等）与下一步建议。不修改任何状态，不代替结案复审。','{"type":"object","properties":{}}'::jsonb,'["mainagent","planner","worker"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_task_progress' AND system ON CONFLICT(key) DO NOTHING;
