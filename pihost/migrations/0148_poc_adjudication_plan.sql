-- PoC independent replay & adjudication input packaging (read-only builtin tool).
-- For each finding of a task: builds a fresh-environment replay plan (replay
-- the bound proof traffic in order, run baseline control, isolate/rollback
-- destructive classes), a judge packet that contains ONLY the root-cause
-- analysis + replay observation logs + binding metadata (explicitly excluding
-- PoC source, raw request payloads and model self-confidence), root-cause-
-- operation dedupe groups (vuln class + normalized endpoint + root-cause
-- signature, never brittle request hashes) and deterministic gaps.
-- Motivated by DeepBinary (independent judge replays each PoC on fresh VMs,
-- reads root cause + replay logs without PoC source, dedupes by defective
-- operation) and SEC-bench Pro (arXiv:2605.26548, LLM judge for precise
-- grading). Pure read-only; never sends requests, runs code or changes state.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('plan_poc_adjudication','只读：PoC 独立回放与判定输入打包（judge_packet 仅含根因分析+回放日志+对照；按根因操作去重分组；缺口与判定契约）；不执行请求/代码、不修改状态。','{"type":"object","properties":{}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='plan_poc_adjudication' AND system ON CONFLICT(key) DO NOTHING;
