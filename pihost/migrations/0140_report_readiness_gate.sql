-- Pre-publication evidence gate (read-only reminder): combines evidence
-- sufficiency audit, verification maturity (L0-L6), remediation claim audit and
-- report section coverage into a clear / review_recommended / hold decision.
-- Motivated by arXiv:2612.35982 (Prompting Strategies and Confidence Filtering in
-- Agentic LLM Vulnerability Detection): filtering reports with a checklist of
-- concrete exploit evidence outperforms model self-reported confidence
-- (ROC-AUC 0.68-0.70 vs 0.47-0.54); AIMultiple 24-LLM benchmark (proof-gated
-- scoring, 4.5% false positives); ARTEX Lite (arXiv:2612.23195, missing control
-- requests); CyberWarBench (2026-12-22, root-cause fix vs mitigation).
-- Pure read-only builtin tool; never blocks publication and never changes state.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_report_readiness','只读：报告发布前的证据门提醒。对本任务及直接关联任务的确认漏洞（confirmed/fixed/resolved）逐条联动证据充分性、验证成熟度（L0–L6）、修复声明审计与报告正文完整性检查，输出 gate（clear/review_recommended/hold）、每条发现的 checklist（观察输出/可复现/对照差分/独立复核/报告正文/修复声明）、阻断项 blockers 与提醒 reminders。依据 arXiv:2612.35982：按具体利用证据清单过滤显著优于模型自报置信度（ROC-AUC 0.68–0.70 vs 0.47–0.54）。仅提醒，不自动阻断发布、不修改报告或任何状态、不替代人工复核。','{"type":"object","properties":{}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_report_readiness' AND system ON CONFLICT(key) DO NOTHING;
