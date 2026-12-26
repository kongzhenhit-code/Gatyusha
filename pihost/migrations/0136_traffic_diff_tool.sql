-- Structured differential between baseline and proof/verification bound traffic:
-- read-only, deterministic status/length/header-name/JSON-field/text-line diff with
-- secret-value redaction and minimal control-request suggestions. Motivated by
-- sekin.in verification bar (reproducible trigger + baseline differential + tied
-- impact), ARTEX Lite (arXiv:2612.23195: 15/18 unsupported authz findings lacked
-- a control request) and AIMultiple 24-LLM benchmark (recorded traffic confirms
-- 94/108). Adds a builtin tool only; no evidence or finding rows are changed.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('diff_finding_traffic','只读：对某漏洞已绑定的 baseline 与 proof/verification 流量做结构化差分（状态码/长度/请求头名/JSON 字段/文本行），输出 verdict（differential_observed/no_meaningful_difference/missing_baseline/missing_proof/no_bindings/inconclusive）、风险提示与最小对照建议；不展示 Authorization/Cookie/token 等敏感值，不修改证据或状态。finding_id 使用独立漏洞记录 ID。','{"type":"object","properties":{"finding_id":{"type":"string"},"baseline_binding_id":{"type":"string"},"proof_binding_id":{"type":"string"}},"required":["finding_id"]}'::jsonb,'["auto","reporter","worker","planner","mainagent","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='diff_finding_traffic' AND system ON CONFLICT(key) DO NOTHING;
