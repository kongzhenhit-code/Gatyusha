-- Non-LLM verification oracle audit (read-only builtin tool).
-- Classifies each confirmed finding by vulnerability category and checks which
-- non-LLM oracle confirmation signals appear in its evidence: out-of-band
-- callbacks (OOB), timing delays, error signatures, payload reflection, business
-- state before/after change, command/code execution output, internal/metadata
-- content, Location redirect, file access, and baseline+proof differential.
-- Motivated by Pentest-Swarm-AI (armur-ai, Dec 2026: non-LLM verification
-- oracles OOB/differential/timing), sekin.in verification bar, ARTEX community
-- edition evidence/quote verification (BaaRai/ARTEX, 2026-12-26) and
-- CyberPersistBench (arXiv:2609.36573: native verification over self-report).
-- Pure read-only heuristics; never changes state or replaces independent review.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_verification_oracles','只读：非 LLM 验证预言机证据审计。按漏洞类别（SQLi/盲注/SSTI/XXE/RCE 或命令注入/SSRF/XSS/开放重定向/文件上传/路径穿越/越权/信息泄露）判断证据中出现了哪些非 LLM 确认信号：带外回连 OOB、时间盲注延迟、错误签名、载荷反射、业务状态前后变化、命令/代码执行输出、内网/元数据内容、Location 跳转、文件访问证据、baseline+proof 对照差分；输出 verdict（oracle_confirmed/oracle_weak/oracle_missing）、已出现/期望/缺失预言机与下一步最小验证建议。依据 Pentest-Swarm-AI 的 non-LLM verification oracles（OOB/differential/timing）与 sekin.in 验证门槛。只读、不修改状态、不替代独立复核。','{"type":"object","properties":{}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_verification_oracles' AND system ON CONFLICT(key) DO NOTHING;
