-- Tool-call canonicalization / parser-differential audit (read-only builtin tool).
-- Motivated by arXiv:2612.50997 "Two Parsers, One Tool Call: Measuring Whether
-- Agent Governance Layers See the Arguments the Tool Receives" (2026-12-31):
-- tool-call arguments are JSON text decoded once by the agent framework and
-- again by the governance layer; when decodes diverge, policy evaluates a
-- different call from the one that runs. 101 argument strings in 11 classes
-- served to 14 agent stacks: frameworks accepted 36-75, disagreed on executed
-- value for 24, and 6 changed a reference policy decision. Pure read-only;
-- never connects to targets, never executes tool calls or echoes raw arguments.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_tool_call_canonicalization','只读：工具调用参数规范化/解析器差异审计（框架与策略层看到的是同一次调用吗？11 类高风险参数形态 + policy/executed/hook 值差分 + 离线差分套件，不回显原始参数、不执行调用）。','{"type":"object","properties":{"target":{"type":"string"},"cases":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"},"tool":{"type":"string"},"raw_arguments":{"type":"string","description":"模型发出的原始 JSON 参数文本"},"executed_value":{"description":"工具函数实际收到的值"},"policy_value":{"description":"策略/治理层校验时看到的值"},"hook_value":{"description":"pre-execution hook 携带的值"},"policy_decision":{"type":"string","enum":["allow","deny","escalate","unknown"]},"expected_types":{"type":"object","additionalProperties":{"type":"string"},"description":"可选：参数名→期望 JSON 类型，用于类型强转提示"},"framework":{"type":"string"}},"required":["raw_arguments"]},"description":"工具调用记录（最多 200 条）"},"limit":{"type":"integer","minimum":1,"maximum":200}},"required":[]}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_tool_call_canonicalization' AND system ON CONFLICT(key) DO NOTHING;
