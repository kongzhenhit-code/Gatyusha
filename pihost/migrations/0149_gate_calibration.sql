-- Gate calibration self-test (read-only builtin tool).
-- Runs six deterministic Gatyusha audit gates (evidence gate stamp, non-LLM
-- verification oracles, claim grounding, evidence authenticity, PoC
-- adjudication plan, task handoff audit) against builtin synthetic known-bad
-- and known-good fixtures, and returns each gate's registry entry (what it
-- compares, input sources, self-reference guard), per-fixture observed vs
-- expected, caught-missed counts and verdict calibrated / drift_detected.
-- Motivated by arXiv:2612.40769 (gates caught 629/691 form faults but 3/2862
-- meaning faults; one gate compared the report against an allow-list that
-- contained the report itself; name what a gate compares, test it on
-- known-bad input, never treat a pass as proof the conclusion is right).
-- Pure read-only; never reads task data, sends requests or changes state.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_gate_calibration','只读：证据门校准自检（六个审计门 × 已知坏/好夹具；输出门登记表、检出/误报计数与 drift 判定）；不读任务数据、不修改状态。','{"type":"object","properties":{}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_gate_calibration' AND system ON CONFLICT(key) DO NOTHING;
