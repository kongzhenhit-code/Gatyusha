-- Business-logic state precondition audit (read-only builtin tool).
-- Identifies business-logic findings (payment/refund/balance, coupon/points/price,
-- order/inventory, concurrency/race/idempotency, workflow state machines) and
-- checks whether the evidence/report documents the state preconditions required
-- to distinguish a real flaw from normal business flow: fresh/reset initial
-- state (not replaying historical refunded orders), concrete before/after state
-- change (numbers or baseline+proof bindings), control baseline (normal flow or
-- another account), external-impact vs internal-ledger boundary, plus category
-- specific checks (order/payment status, concurrency method & repeat count,
-- multi-account/repeat abuse scope, stock/quantity values, state sequence).
-- Motivated by AIMultiple 24-LLM benchmark (22/24 models reported real business
-- logic errors outside the answer key; 4.5% false positives) and report
-- guidance ("internal ledger changes are not external fund loss"). Pure
-- read-only heuristics; never changes state or marks findings as false positives.
INSERT INTO tools(key,description,schema,agents,enabled,system,kind) VALUES
('audit_business_logic_preconditions','只读：业务逻辑类发现的状态前提对照审计。识别支付/退款/余额、优惠券/积分/价格、订单/库存、竞态/并发/幂等、流程状态机类确认漏洞，逐条检查是否写明：新的/已重置初始状态（非历史已退款订单）、状态前后具体变化（数值或 baseline+proof 差分）、正常流程/另一账号对照、外部实际影响与内部账本变化的边界；并按类别附加订单/支付状态、并发方式与次数、多账号/重复领取范围、库存数量前后值、状态转换顺序检查。输出 verdict（preconditions_documented/missing_preconditions）、缺失前提与补证建议。依据 AIMultiple（22/24 模型报告答案集外业务逻辑错误）与报告规范（内部账本变动不等同外部资金损失）。不修改任何状态、不自动判误报。','{"type":"object","properties":{}}'::jsonb,'["mainagent","planner","worker","pentest"]'::jsonb,true,true,'builtin')
ON CONFLICT(key) DO NOTHING;
INSERT INTO tool_defaults(key,description,schema,agents)
 SELECT key,description,schema,agents FROM tools WHERE key='audit_business_logic_preconditions' AND system ON CONFLICT(key) DO NOTHING;
