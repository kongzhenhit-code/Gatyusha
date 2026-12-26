import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildEvidenceGateStamp,
  type ReadinessFindingInput,
} from "../src/domains/findings/readiness.ts";

const completeReport = [
  "## 复现条件",
  "需要普通用户登录身份，无需管理员权限。",
  "## 复现步骤",
  "1. 向搜索接口发送带单引号的 q 参数。",
  "## 证据",
  "GET /api/search?q=1' -> HTTP/1.1 500 Internal Server Error，响应包含 SQL syntax error。",
  "## 影响边界",
  "仅确认当前数据库查询可报错注入，未进一步读取业务数据。",
  "## 根因分析",
  "q 参数被字符串拼接进 SQL 语句，未做参数化。",
  "## 修复建议",
  "改为参数化查询并对输入做长度与字符集限制。",
  "## 复测方法",
  "修复后重新发送同一请求，确认不再返回 500 或 SQL 报错。",
].join("\n");

const sqli = (over: Partial<ReadinessFindingInput> = {}): ReadinessFindingInput => ({
  finding_id: 301,
  vulnclass: "SQL注入",
  name: "搜索接口报错注入",
  summary: "q 参数可触发数据库报错并泄露查询结构",
  evidence: "GET /api/search?q=1' -> HTTP/1.1 500 Internal Server Error，响应包含 SQL syntax error",
  severity: "high",
  status: "confirmed",
  verification_status: "verified",
  report: completeReport,
  report_status: "completed",
  report_quality: {},
  bindings: [{ role: "proof", method: "GET", url: "/api/search?q=1'", status: 500 }],
  retests: [],
  ...over,
});

test("完整证据 + 独立复核 + 完整报告 → 戳记 gate=clear、advisory、非阻断", () => {
  const stamp = buildEvidenceGateStamp(sqli(), Date.parse("2026-12-27T00:00:00Z"))!;
  assert.equal(stamp.gate, "clear");
  assert.equal(stamp.decision, "publish");
  assert.equal(stamp.advisory, true);
  assert.equal(stamp.blocking, false);
  assert.equal(stamp.level, 4);
  assert.equal(stamp.checklist_total, 4);
  assert.equal(stamp.checklist_passed, 4);
  assert.deepEqual(stamp.blockers, []);
  assert.equal(stamp.computed_at, "2026-12-27T00:00:00.000Z");
  assert.ok(stamp.note.includes("不阻断"));
});

test("未独立复核 + 报告占位 → gate=hold，blockers 含 not_independently_verified 与报告项", () => {
  const stamp = buildEvidenceGateStamp(
    sqli({ verification_status: "not_reviewed", report: "基础模板，待补充完整报告", report_status: "completed" }),
    Date.parse("2026-12-27T00:00:00Z"),
  )!;
  assert.equal(stamp.gate, "hold");
  assert.equal(stamp.decision, "hold");
  assert.ok(stamp.blockers.some((b) => b.includes("独立复核")));
  assert.ok(stamp.blockers.some((b) => b.includes("报告缺少有正文的必需章节")));
  assert.equal(stamp.checklist_total, 4);
  assert.equal(stamp.checklist_passed, 2);
});

test("待补证状态（缺 baseline 的认证类）→ hold 且 blocker 指明对照", () => {
  const stamp = buildEvidenceGateStamp(
    sqli({
      vulnclass: "IDOR",
      name: "订单详情越权访问",
      summary: "可越权读取他人订单详情",
      evidence: "GET /api/orders/1001 返回他人订单数据",
      bindings: [{ role: "proof", method: "GET", url: "/api/orders/1001", status: 200 }],
      report: completeReport.replace(/SQL 注入/g, "越权访问"),
    }),
    1_800_000_000_000,
  )!;
  assert.equal(stamp.gate, "hold");
  assert.ok(stamp.blockers.some((b) => b.includes("baseline")));
  assert.equal(stamp.computed_at, new Date(1_800_000_000_000).toISOString());
});

test("无 blocker 但有提醒（修复/状态提醒）→ review_recommended 而非 clear", () => {
  const stamp = buildEvidenceGateStamp(
    sqli({ status: "fixed", report_quality: { remediation: "已完成修复并关闭工单，请复测确认" } }),
    Date.parse("2026-12-27T00:00:00Z"),
  )!;
  assert.equal(stamp.decision, "publish_with_caveats");
  assert.equal(stamp.gate, "review_recommended");
  assert.deepEqual(stamp.blockers, []);
  assert.ok(stamp.reminders.length >= 1);
  // remediation_clear 非必需项不计入 checklist_total
  assert.equal(stamp.checklist_total, 4);
});

test("排除状态（pending/false_positive）或非法 id 返回 null；合法数字字符串 id 可用", () => {
  assert.equal(buildEvidenceGateStamp(sqli({ status: "false_positive" })), null);
  assert.equal(buildEvidenceGateStamp(sqli({ status: "pending" })), null);
  assert.equal(buildEvidenceGateStamp(sqli({ finding_id: 0 })), null);
  const stamp = buildEvidenceGateStamp(sqli({ finding_id: "302" }), Date.parse("2026-12-27T00:00:00Z"))!;
  assert.equal(stamp.gate, "clear");
});
