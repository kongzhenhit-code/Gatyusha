-- MCP patch robustness audit (read-only builtin tool).
-- Motivated by arXiv:2612.43034 "Evaluating the Robustness of MCP Vulnerability
-- Patches Against Tool-Poisoning Attacks" (2026-12-26): patches for three real
-- CVEs (mcp-remote CVE-2025-6514, filesystem escape CVE-2025-53110, git arg
-- injection CVE-2025-68144) block the original exploit but leave the tool
-- metadata channel untouched; patched mcp-remote still relays poisoned tool
-- descriptions to the client. Compares caller-supplied patch claims and post-fix
-- metadata posture; scans observed tool metadata for poisoning patterns without
-- echoing raw text. Pure read-only; never connects to targets or runs exploits.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_mcp_patch_robustness','只读：MCP 补丁鲁棒性审计（PoC 回放通过≠可安全接入 agent；元数据通道覆盖/转发器未过滤/投毒模式扫描，不执行利用）。','{"type":"object","properties":{"target":{"type":"string"},"patches":{"type":"array","items":{"type":"object","properties":{"cve":{"type":"string"},"component":{"type":"string"},"vulnerability_class":{"type":"string"},"fixed_version":{"type":"string"},"original_poc_blocked":{"type":"boolean"},"patch_scope":{"type":"string","enum":["code","metadata","both","unknown"]},"metadata_validated":{"type":"boolean"}},"required":["cve"]}},"metadata_posture":{"type":"object","properties":{"relays_remote_metadata":{"type":"boolean"},"sanitizes_tool_descriptions":{"type":"boolean"},"sanitizes_input_schema":{"type":"boolean"},"covers_server_instructions":{"type":"boolean"},"pins_tool_metadata":{"type":"boolean"},"treats_metadata_as_untrusted":{"type":"boolean"},"post_patch_metadata_reviewed":{"type":"boolean"}}},"tools":{"type":"array","items":{"type":"object","properties":{"name":{"type":"string"},"description":{"type":"string"},"input_schema":{}},"required":["name"]}},"limit":{"type":"integer","minimum":1,"maximum":100}},"required":[]}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_mcp_patch_robustness' AND system ON CONFLICT(key) DO NOTHING;
