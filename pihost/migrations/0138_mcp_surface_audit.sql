-- AI Agent / MCP attack surface audit (read-only builtin tool).
-- Motivated by the 2026-12-21 MCP CVE cluster (CVE-2026-155803 AWS Serverless MCP
-- template injection under --allow-write; CVE-2026-155815 mcp-python-interpreter
-- unauthenticated 0.0.0.0 run_python_code; CVE-2026-156489 Logfire tool-name
-- format-string injection; CVE-2026-25871 cli-mcp-server .. path confinement bypass;
-- CVE-2026-137308 markdownify-mcp SSRF bypass; CVE-2026-129995 mcp-ssh-manager RCE;
-- CVE-2026-145359 MCPJungle /init missing auth), Verno Index (568 entries, Dec 25),
-- ADSH (arXiv:2612.40277) and HoneyAgent (arXiv:2612.36015). Pure deterministic
-- analysis of caller-supplied observations; never contacts targets or changes state.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_mcp_surface','只读：基于调用方提供的 MCP server / AI agent 观测（工具名/描述/input_schema/annotations、传输方式、监听地址、认证、写开关、组件版本），输出确定性攻击面审计：已知受影响版本匹配（2026-12-21 MCP CVE 集群）、未认证远程暴露、工具元数据投毒/工具名注入、模板注入、路径限制与 SSRF 绕过、命令/代码执行、过度代理、间接提示注入链；给出风险评分、按优先级排序的只读测试计划（ADSH 注入点→目标工具→载荷）、每条验证所需的证据项与 HoneyAgent 式蜜罐建议。不主动连接目标、不发起写操作、不修改任何状态，不替代授权评估与独立复核。','{"type":"object","properties":{"target":{"type":"string"},"kind":{"type":"string","enum":["mcp_server","agent_platform","tool_runtime"]},"transport":{"type":"string","enum":["stdio","streamable-http","sse","http","unknown"]},"bind_host":{"type":"string"},"auth":{"type":"string","enum":["none","api_key","oauth","unknown"]},"write_enabled":{"type":"boolean"},"tools":{"type":"array","items":{"type":"object","properties":{"name":{"type":"string"},"description":{"type":"string"},"input_schema":{},"annotations":{"type":"object"}},"required":["name"]}},"versions":{"type":"object","additionalProperties":{"type":"string"}},"notes":{"type":"string"}},"required":[]}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_mcp_surface' AND system ON CONFLICT(key) DO NOTHING;
