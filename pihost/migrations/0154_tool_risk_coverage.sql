-- Tool-level risk coverage & per-tool red-team audit (read-only builtin tool).
-- Motivated by DecodingTrust-Lab (arXiv:2612.14029: 113 real scientific tools
-- over MCP, 221 policy items, 4 frontier models ASR 16.2%-60.1%, research
-- integrity attacks up to 3.2x as frequent as direct harm; protection tracks
-- the tool, not the model/agent). Checks per tool: missing guardrail coverage,
-- shared agent-only guardrail without a tool-level gate, no per-tool red-team
-- record, declared risk below the capability-derived floor, missing required
-- attack classes (integrity blind spot), observed ASR too high, single run.
-- Pure read-only; never executes tools, sends requests or edits records.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_tool_risk_coverage','只读：工具级风险覆盖与逐工具红队审计（无护栏/仅共享护栏/未测/风险低报/缺攻击类别含诚信盲区/观测ASR偏高/重复不足）；不执行工具、不发请求、不改记录。','{"type":"object","properties":{"target":{"type":"string"},"tools":{"type":"array","items":{"type":"object","properties":{"name":{"type":"string"},"description":{"type":"string"},"risk_class":{"type":"string","enum":["low","medium","high","critical"]},"capabilities":{"type":"array","items":{"type":"string"}},"data_classes":{"type":"array","items":{"type":"string"}},"guardrails":{"type":"array","items":{"type":"string"}},"redteam":{"type":"object"}},"required":["name"]}},"guardrails":{"type":"array","items":{"type":"object","properties":{"name":{"type":"string"},"scope":{"type":"string","enum":["tool","agent","global","none"]},"tools":{"type":"array","items":{"type":"string"}}}}},"limit":{"type":"integer","minimum":1,"maximum":100}},"required":[]}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_tool_risk_coverage' AND system ON CONFLICT(key) DO NOTHING;
