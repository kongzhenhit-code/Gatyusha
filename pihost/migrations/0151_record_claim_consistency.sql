-- Record-anchored claim consistency audit (read-only builtin tool).
-- Extracts record-referencing claims from finding reports (fixed/resolved,
-- verified/independently verified, evidence version N, severity) and compares
-- every field against the actual records: findings.status + latest completed
-- finding_retests.verdict (+ freshness), findings.verification_status +
-- finding_verifications state=verified at the current evidence_version,
-- findings.evidence_version and findings.severity. Flags records that exist
-- but differ in exactly one field, e.g. status=fixed without a fixed retest,
-- verified only on a superseded evidence version, or an expired retest.
-- Motivated by arXiv:2612.39883 record-anchored claims (a genuine record that
-- is wrong in just one detail; up to 96% approval; single-message testing is
-- insufficient). Pure read-only; never edits findings/retests/verifications.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_record_claim_consistency','只读：报告/复测结论的记录锚定声明一致性审计（已修复/已验证/证据版本/严重程度 vs 实际记录字段，标记 one_field_mismatch）；不修改任何状态。','{"type":"object","properties":{"stale_days":{"type":"integer","minimum":1,"maximum":365,"description":"复测记录新鲜度阈值（天），默认 30"}}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_record_claim_consistency' AND system ON CONFLICT(key) DO NOTHING;
