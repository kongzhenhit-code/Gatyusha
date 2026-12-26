import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildBusinessLogicAuditReport,
  buildBusinessLogicFinding,
  type BusinessLogicFindingInput,
} from "../src/domains/findings/business-logic.ts";

const refund = (over: Partial<BusinessLogicFindingInput> = {}): BusinessLogicFindingInput => ({
  finding_id: 501,
  vulnclass: "业务逻辑漏洞-退款",
  name: "退款接口可重复退款",
  summary: "同一已支付订单可多次退款，余额由 0 元变为 200 元",
  evidence: "新建订单并完成支付（订单状态=已支付），第一次退款后余额由 0 元变为 100 元，第二次退款后余额由 100 元变为 200 元；正常未退款订单对照仅可退款一次。",
  severity: "high",
  status: "confirmed",
  verification_status: "verified",
  report: "## 复现条件\n使用新建订单并完成支付，初始状态为已支付、未退款。\n## 复现步骤\n1. 调用退款接口两次。\n## 证据\n余额由 0 元变为 200 元，可提现到账。\n## 影响边界\n确认可提现金额为 200 元，形成外部实际资金影响。",
  report_quality: {},
  bindings: [],
  ...over,
});

test("完整退款发现：新订单 + 已支付状态 + 前后数值 + 对照 + 外部影响 → preconditions_documented", () => {
  const r = buildBusinessLogicFinding(refund()).result!;
  assert.equal(r.category, "payment_refund");
  assert.equal(r.verdict, "preconditions_documented");
  assert.deepEqual(r.missing, []);
  const ids = Object.fromEntries(r.checks.map((c) => [c.id, c.passed]));
  assert.equal(ids.initial_state, true);
  assert.equal(ids.state_change, true);
  assert.equal(ids.control_baseline, true);
  assert.equal(ids.impact_boundary, true);
  assert.equal(ids.order_state, true);
});

test("重放历史已退款订单、只说“退款成功”，无初始状态/订单状态/对照 → missing_preconditions", () => {
  const r = buildBusinessLogicFinding(refund({
    name: "退款接口重复退款",
    summary: "退款接口可重复退款成功",
    evidence: "调用 /api/refund 返回 200，退款成功",
    report: "",
  })).result!;
  assert.equal(r.category, "payment_refund");
  assert.equal(r.verdict, "missing_preconditions");
  assert.ok(r.missing.includes("initial_state"));
  assert.ok(r.missing.includes("state_change"));
  assert.ok(r.missing.includes("control_baseline"));
  assert.ok(r.missing.includes("impact_boundary"));
  assert.ok(r.missing.includes("order_state"));
  assert.ok(r.cautions.some((c) => c.includes("历史已退款")));
  assert.ok(r.next_checks.some((c) => c.includes("干净")));
  assert.ok(r.next_checks.some((c) => c.includes("订单/支付状态")));
});

test("仅内部账本变化未说明外部影响 → impact_boundary 缺失且有规范警示", () => {
  const r = buildBusinessLogicFinding(refund({
    summary: "重复退款使账户余额增加",
    evidence: "使用新账号新订单并完成支付，退款后账户余额由 0 元变为 100 元；正常订单对照仅退款一次。",
    report: "仅观察到系统内部账本余额变化。",
  })).result!;
  assert.equal(r.verdict, "missing_preconditions");
  assert.deepEqual(r.missing, ["impact_boundary"]);
  assert.ok(r.cautions.some((c) => c.includes("内部账本")));
  assert.ok(r.next_checks.some((c) => c.includes("外部实际影响")));
});

test("状态变化也可由 baseline+proof 绑定满足；非业务逻辑发现被排除", () => {
  const r = buildBusinessLogicFinding(refund({
    summary: "订单状态可被异常修改",
    evidence: "新订单初始状态为待支付，调用接口后订单状态发生变化；另一账号对照正常。",
    report: "确认造成外部实际影响：订单已发货。",
    bindings: [{ role: "baseline", method: "GET", url: "/api/orders/1" }, { role: "proof", method: "POST", url: "/api/orders/1/pay" }],
  })).result!;
  assert.equal(r.checks.find((c) => c.id === "state_change")!.passed, true);
  assert.equal(r.checks.find((c) => c.id === "state_change")!.detail, "已绑定 baseline 与 proof 流量可供差分");
  const excluded = buildBusinessLogicFinding({
    finding_id: 9,
    vulnclass: "SQL注入",
    name: "搜索接口报错注入",
    summary: "q 参数可触发数据库报错",
    status: "confirmed",
  });
  assert.equal(excluded.result, null);
  assert.equal(excluded.excluded?.finding_id, 9);
  assert.ok(excluded.excluded?.reason.includes("非业务逻辑类"));
});

test("竞态/并发：缺并发方式与次数 → missing；补“10 个并发请求同时发起，重复 3 次” → documented", () => {
  const missing = buildBusinessLogicFinding({
    finding_id: 502,
    vulnclass: "竞态条件",
    name: "库存核销超卖",
    summary: "同一库存可被重复扣减",
    evidence: "新账号领取优惠券，库存由 10 件变为 8 件，另一账号对照正常，未形成外部资金损失。",
    report: "存在可重复触发的问题。",
    status: "confirmed",
  }).result!;
  assert.equal(missing.category, "concurrency");
  assert.equal(missing.verdict, "missing_preconditions");
  assert.ok(missing.missing.includes("concurrent_execution"));
  assert.ok(missing.missing.includes("repeat_count"));
  assert.ok(missing.cautions.some((c) => c.includes("并发次数")));

  const ok = buildBusinessLogicFinding({
    finding_id: 503,
    vulnclass: "竞态条件",
    name: "库存并发超卖",
    summary: "并发请求下库存被超卖",
    evidence: "新账号在新订单上同时发起 10 个并发请求，重复 3 次均观察库存由 5 件变为 0 件；正常单请求对照库存由 5 件变为 4 件；未形成外部资金损失。",
    report: "并发 10 线程请求，重复 3 次结果一致。",
    status: "confirmed",
  }).result!;
  assert.equal(ok.category, "concurrency");
  assert.equal(ok.verdict, "preconditions_documented");
  assert.ok(ok.checks.find((c) => c.id === "repeat_count")!.passed);
  assert.ok(ok.checks.find((c) => c.id === "concurrent_execution")!.passed);
});

test("优惠券/积分：单账号一次成功不足 → missing abuse_scope；补另一账号对照 → documented", () => {
  const missing = buildBusinessLogicFinding({
    finding_id: 504,
    vulnclass: "优惠券滥用",
    name: "优惠券可叠加使用",
    summary: "同一订单可叠加多张优惠券",
    evidence: "新账号新订单，优惠券使用后价格由 100 元变为 50 元，正常请求对照只能使用一张，提现不可用但已实际支付 50 元。",
    report: "",
    status: "confirmed",
  }).result!;
  assert.equal(missing.category, "coupon_points_price");
  assert.ok(missing.missing.includes("abuse_scope"));
  assert.ok(missing.checks.find((c) => c.id === "abuse_scope")!.passed === false);

  const ok = buildBusinessLogicFinding({
    finding_id: 505,
    vulnclass: "优惠券滥用",
    name: "优惠券可无限叠加",
    summary: "同一订单可叠加多张优惠券",
    evidence: "新账号新订单，另一账号对照仅可用一张；使用 5 张优惠券后价格由 100 元变为 0 元，可消费购买成功，形成外部实际影响。",
    report: "",
    status: "confirmed",
  }).result!;
  assert.equal(ok.verdict, "preconditions_documented");
  assert.ok(ok.checks.find((c) => c.id === "abuse_scope")!.passed);
});

test("订单/库存：缺数量前后值 → missing quantity_observation；补数值 → documented", () => {
  const missing = buildBusinessLogicFinding({
    finding_id: 506,
    vulnclass: "库存逻辑",
    name: "下单接口库存扣减异常",
    summary: "订单创建后库存数量异常",
    evidence: "新账号新订单，正常请求对照正常，可消费购买成功。",
    report: "",
    status: "confirmed",
  }).result!;
  assert.equal(missing.category, "order_inventory");
  assert.ok(missing.missing.includes("quantity_observation"));
  const ok = buildBusinessLogicFinding({
    finding_id: 507,
    vulnclass: "库存逻辑",
    name: "下单接口库存扣减异常",
    summary: "订单创建后库存异常",
    evidence: "新账号新订单，库存数量由 10 件变为 0 件，正常请求对照库存由 10 件变为 9 件，可消费购买成功。",
    report: "",
    status: "confirmed",
  }).result!;
  assert.equal(ok.verdict, "preconditions_documented");
});

test("流程状态机：缺状态转换顺序 → missing state_sequence；补顺序 → documented", () => {
  const missing = buildBusinessLogicFinding({
    finding_id: 508,
    vulnclass: "审批流程绕过",
    name: "审批状态可被跳过",
    summary: "未审批订单直接变为已通过",
    evidence: "新账号新订单，正常请求对照需审批，未形成外部资金损失。",
    report: "",
    status: "confirmed",
  }).result!;
  assert.equal(missing.category, "workflow");
  assert.ok(missing.missing.includes("state_sequence"));
  const ok = buildBusinessLogicFinding({
    finding_id: 509,
    vulnclass: "审批流程绕过",
    name: "审批状态可被跳过",
    summary: "未审批订单直接变为已通过",
    evidence: "新账号新订单，第一步提交订单（待审批），第二步直接调用通过接口，状态由待审批变为已通过；正常请求对照需先审批，未形成外部资金损失。",
    report: "",
    status: "confirmed",
  }).result!;
  assert.equal(ok.verdict, "preconditions_documented");
});

test("排序、排除、截断与空输入：missing 排前；误报排除；limit 生效", () => {
  const report = buildBusinessLogicAuditReport([
    refund({ finding_id: 601 }),
    refund({ finding_id: 602, evidence: "退款成功", report: "", summary: "退款可重复" }),
    refund({ finding_id: 603, status: "false_positive" }),
    { finding_id: 604, vulnclass: "SQL注入", name: "x", summary: "y", status: "confirmed" },
  ], 1);
  assert.equal(report.summary.findings_in_scope, 4);
  assert.equal(report.summary.eligible, 2);
  assert.equal(report.summary.excluded, 2);
  assert.equal(report.summary.documented, 1);
  assert.equal(report.summary.missing, 1);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0]!.finding_id, 602);
  assert.equal(report.summary.truncated, true);
  assert.ok((report.summary.missing_by_check.initial_state ?? 0) >= 1);
  assert.ok(report.recommendations.some((r) => r.includes("AIMultiple")));
  const empty = buildBusinessLogicAuditReport([]);
  assert.equal(empty.summary.eligible, 0);
  assert.ok(empty.recommendations.some((r) => r.includes("没有进入业务状态前提审计")));
  assert.ok(empty.limits.length >= 3);
});
