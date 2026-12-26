import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildReportReadinessReport,
  checkReportCoverage,
  evaluateFindingReadiness,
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
  finding_id: 201,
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

const idor = (over: Partial<ReadinessFindingInput> = {}): ReadinessFindingInput => ({
  finding_id: 202,
  vulnclass: "IDOR",
  name: "订单详情越权访问",
  summary: "可越权读取他人订单详情",
  evidence: "GET /api/orders/1001 返回他人订单数据",
  severity: "high",
  status: "confirmed",
  verification_status: "verified",
  report: completeReport.replace(/SQL 注入/g, "越权访问"),
  report_status: "completed",
  report_quality: {},
  bindings: [
    { role: "baseline", method: "GET", url: "/api/orders/1000", status: 403 },
    { role: "proof", method: "GET", url: "/api/orders/1001", status: 200 },
  ],
  retests: [],
  ...over,
});

test("完整证据 + 独立复核 + 报告完整（SQLi）→ decision=publish、gate=clear", () => {
  const r = evaluateFindingReadiness(sqli()).result!;
  assert.equal(r.level, 4);
  assert.equal(r.evidence_verdict, "sufficient");
  assert.equal(r.decision, "publish");
  assert.deepEqual(r.blockers, []);
  const byId = Object.fromEntries(r.checklist.map((c) => [c.id, c.passed]));
  assert.equal(byId.observation, true);
  assert.equal(byId.reproduction, true);
  assert.equal(byId.control_baseline, true);
  assert.equal(byId.independent_verified, true);
  assert.equal(byId.report_written, true);
  const report = buildReportReadinessReport([sqli()]);
  assert.equal(report.gate, "clear");
  assert.equal(report.summary.publish, 1);
  assert.ok(report.basis.includes("evidence_checklist_not_self_confidence"));
});

test("认证类缺 baseline 对照 → hold + missing_control_baseline（即使已独立复核）", () => {
  const r = evaluateFindingReadiness(idor({ bindings: [{ role: "proof", method: "GET", url: "/api/orders/1001", status: 200 }] })).result!;
  assert.equal(r.level, 2);
  assert.equal(r.decision, "hold");
  assert.ok(r.blockers.some((b) => b.includes("baseline")));
  const control = r.checklist.find((c) => c.id === "control_baseline")!;
  assert.equal(control.required, true);
  assert.equal(control.passed, false);
  const report = buildReportReadinessReport([idor({ bindings: [{ role: "proof", method: "GET", url: "/api/orders/1001", status: 200 }] })]);
  assert.equal(report.gate, "hold");
  assert.equal(report.summary.blockers_by_type.missing_control_baseline, 1);
  assert.ok(report.recommendations.some((x) => x.includes("ARTEX")));
});

test("认证类补 baseline + proof 并有一次独立复测复现 → publish", () => {
  const r = evaluateFindingReadiness(idor({ retests: [{ status: "completed", verdict: "reproduced", summary: "独立会话复测仍可越权", finished_at: "2026-12-26T12:00:00Z" }] })).result!;
  assert.equal(r.level, 5);
  assert.equal(r.decision, "publish");
  const report = buildReportReadinessReport([idor({ retests: [{ status: "completed", verdict: "reproduced", summary: "独立会话复测仍可越权", finished_at: "2026-12-26T12:00:00Z" }] })]);
  assert.equal(report.gate, "clear");
});

test("报告缺失 / 模板占位 / 缺章节 → hold 且报告类 blocker 分类正确", () => {
  const empty = evaluateFindingReadiness(sqli({ report: "" })).result!;
  assert.equal(empty.decision, "hold");
  assert.ok(empty.blockers.some((b) => b.includes("报告正文为空")));
  assert.equal(empty.report_present, false);
  assert.ok(empty.report_missing_sections.length === 7);

  const placeholder = evaluateFindingReadiness(sqli({ report: completeReport + "\n基于已登记证据整理。影响范围待结合实际根因补充修复措施。" })).result!;
  assert.equal(placeholder.decision, "hold");
  assert.ok(placeholder.blockers.some((b) => b.includes("占位")));

  const missing = evaluateFindingReadiness(sqli({ report: "## 概述\n只有一段概述，没有其他章节。" })).result!;
  assert.equal(missing.decision, "hold");
  assert.ok(missing.blockers.some((b) => b.includes("缺少有正文的必需章节")));
  assert.ok(missing.report_missing_sections.includes("复现步骤"));
  assert.equal(missing.report_missing_sections.includes("影响边界"), true);
  const report = buildReportReadinessReport([sqli({ report: "" })]);
  assert.equal(report.summary.blockers_by_type.report_missing_or_placeholder, 1);
});

test("声称成功但无观察输出（利用成功幻觉）→ hold + unsupported_success_claim", () => {
  const r = evaluateFindingReadiness(sqli({
    vulnclass: "越权访问",
    name: "任意用户订单可越权读取",
    summary: "成功越权读取任意用户订单",
    evidence: "已验证，确实存在该漏洞",
    bindings: [],
    verification_status: "not_reviewed",
  })).result!;
  assert.equal(r.decision, "hold");
  assert.ok(r.blockers.some((b) => b.includes("声称成功但无观察输出")));
  assert.ok(r.blockers.some((b) => b.includes("L0") || b.includes("L1")));
  const report = buildReportReadinessReport([sqli({ vulnclass: "越权访问", name: "任意用户订单可越权读取", summary: "成功越权读取任意用户订单", evidence: "已验证，确实存在该漏洞", bindings: [], verification_status: "not_reviewed" })]);
  assert.equal(report.summary.blockers_by_type.unsupported_success_claim, 1);
});

test("未完成独立复核 → hold + not_independently_verified（证据本身充分时也要等复核）", () => {
  const r = evaluateFindingReadiness(sqli({ verification_status: "not_reviewed" })).result!;
  assert.equal(r.decision, "hold");
  assert.ok(r.blockers.some((b) => b.includes("尚未完成独立复核")));
  assert.equal(r.checklist.find((c) => c.id === "independent_verified")!.passed, false);
});

test("修复/结案声明只看到临时缓解 → hold + remediation_red_flag，checklist 标红", () => {
  const r = evaluateFindingReadiness(sqli({
    status: "fixed",
    report: completeReport.replace("改为参数化查询并对输入做长度与字符集限制。", "将应用文件设为只读（chmod a-w），关闭注册入口，重放原 PoC 失败。"),
    retests: [{ status: "completed", verdict: "fixed", summary: "重放原 PoC 返回 403", finished_at: "2026-12-26T12:00:00Z" }],
  })).result!;
  assert.equal(r.remediation_verdict, "mitigation_only_risk");
  assert.equal(r.decision, "hold");
  assert.ok(r.blockers.some((b) => b.includes("修复/结案声明存在风险")));
  const rem = r.checklist.find((c) => c.id === "remediation_clear")!;
  assert.equal(rem.required, false);
  assert.equal(rem.passed, false);
  const report = buildReportReadinessReport([sqli({
    status: "fixed",
    report: completeReport.replace("改为参数化查询并对输入做长度与字符集限制。", "将应用文件设为只读（chmod a-w），关闭注册入口，重放原 PoC 失败。"),
    retests: [{ status: "completed", verdict: "fixed", summary: "重放原 PoC 返回 403", finished_at: "2026-12-26T12:00:00Z" }],
  })]);
  assert.equal(report.summary.blockers_by_type.remediation_red_flag, 1);
});

test("修复声明为 unverified_fix 时只提醒不阻断 → publish_with_caveats、gate=review_recommended", () => {
  const vagueReport = completeReport
    .replace("q 参数被字符串拼接进 SQL 语句，未做参数化。", "查询异常已处理，具体原因待补充。")
    .replace("改为参数化查询并对输入做长度与字符集限制。", "已完成修复并关闭工单，请复测确认。");
  const r = evaluateFindingReadiness(sqli({
    status: "fixed",
    report: vagueReport,
    report_quality: { remediation: "已完成修复并关闭工单，请复测确认" },
    retests: [],
  })).result!;
  assert.equal(r.remediation_verdict, "unverified_fix");
  assert.equal(r.decision, "publish_with_caveats");
  assert.deepEqual(r.blockers, []);
  assert.ok(r.reminders.some((m) => m.includes("unverified_fix")));
  const report = buildReportReadinessReport([sqli({
    status: "fixed",
    report: vagueReport,
    report_quality: { remediation: "已完成修复并关闭工单，请复测确认" },
    retests: [],
  })]);
  assert.equal(report.gate, "review_recommended");
  assert.equal(report.summary.publish_with_caveats, 1);
  assert.ok(report.reminders.length >= 1);
});

test("pending/in_progress/false_positive/duplicate/ignored 不进入报告发布范围", () => {
  const report = buildReportReadinessReport([
    sqli({ finding_id: 1, status: "pending" }),
    sqli({ finding_id: 2, status: "in_progress" }),
    sqli({ finding_id: 3, status: "false_positive" }),
    sqli({ finding_id: 4, status: "duplicate" }),
    sqli({ finding_id: 5, status: "ignored" }),
    sqli({ finding_id: 6 }),
  ]);
  assert.equal(report.summary.reportable, 1);
  assert.equal(report.summary.excluded, 5);
  assert.deepEqual(report.excluded.map((e) => e.finding_id).sort(), [1, 2, 3, 4, 5]);
  assert.equal(report.findings[0]!.finding_id, 6);
});

test("排序与截断：hold 排最前；limit 生效 truncated=true；空输入 gate=clear 且 reportable=0", () => {
  const items = [
    sqli({ finding_id: 301 }),
    sqli({ finding_id: 302, verification_status: "not_reviewed" }),
    sqli({ finding_id: 303, report: "" }),
  ];
  const report = buildReportReadinessReport(items, 2);
  assert.equal(report.findings.length, 2);
  assert.equal(report.summary.truncated, true);
  assert.ok(report.findings.every((f) => f.decision === "hold"));
  for (let i = 1; i < report.findings.length; i++) {
    const rank = (d: string) => ({ hold: 0, publish_with_caveats: 1, publish: 2 })[d] ?? 0;
    assert.ok(rank(report.findings[i - 1]!.decision) <= rank(report.findings[i]!.decision));
  }
  const empty = buildReportReadinessReport([]);
  assert.equal(empty.gate, "clear");
  assert.equal(empty.summary.reportable, 0);
  assert.ok(empty.recommendations.some((r) => r.includes("没有可进入报告发布范围")));
  assert.ok(empty.recommendations.some((r) => r.includes("arXiv:2612.35982")));
});

test("checkReportCoverage：章节标题带正文才算覆盖；代码块内的 # 不当作标题", () => {
  const good = checkReportCoverage(completeReport);
  assert.deepEqual(good, { present: true, placeholder: false, missingSections: [] });
  const fenced = checkReportCoverage("## 复现条件\n身份：普通用户\n## 复现步骤\n1. 发送请求\n```\n## 影响边界\n内容\n```\n## 证据\n内容\n");
  assert.equal(fenced.missingSections.includes("影响边界"), true);
  assert.deepEqual(checkReportCoverage("").present, false);
});
