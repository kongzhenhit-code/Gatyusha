import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildMaturityFinding,
  buildVerificationMaturityReport,
  type MaturityFindingInput,
} from "../src/domains/findings/maturity.ts";

const baseline = {role: "baseline", method: "GET", url: "/api/orders/1000", status: 403};
const proof = {role: "proof", method: "GET", url: "/api/orders/1001", status: 200};

const idor = (over: Partial<MaturityFindingInput> = {}): MaturityFindingInput => ({
  finding_id: 61,
  vulnclass: "IDOR",
  name: "订单详情越权访问",
  summary: "可越权读取他人订单详情",
  evidence: "",
  severity: "high",
  status: "confirmed",
  verification_status: "not_reviewed",
  bindings: [],
  retests: [],
  ...over,
});

const sqli = (over: Partial<MaturityFindingInput> = {}): MaturityFindingInput => ({
  finding_id: 71,
  vulnclass: "SQL注入",
  name: "搜索接口报错注入",
  summary: "q 参数可触发数据库报错",
  evidence: "GET /api/search?q=1' -> HTTP/1.1 500 Internal Server Error，响应包含 SQL syntax error",
  severity: "high",
  status: "confirmed",
  verification_status: "not_reviewed",
  bindings: [],
  retests: [],
  ...over,
});

test("L0 仅声明：无证据且声称成功 → level 0，给出补证方向", () => {
  const r = buildMaturityFinding(idor({evidence: "已验证，确实存在", summary: "成功越权读取任意用户订单"}))!;
  assert.equal(r.level, 0);
  assert.equal(r.level_name, "claimed");
  assert.equal(r.signals.observed, false);
  assert.equal(r.next_level?.level, 1);
  assert.ok(r.next_level?.missing.some((m) => m.includes("实际观察输出")));
  assert.ok(r.cautions.some((c) => c.includes("独立复核")));
  assert.ok(r.cautions.some((c) => c.includes("baseline")));
});

test("L1 仅观察：有状态码/响应描述但无复现请求 → level 1", () => {
  const r = buildMaturityFinding(idor({
    summary: "页面异常",
    evidence: "响应状态 200，返回了当前用户列表数据内容",
    vulnclass: "信息泄露",
    name: "列表接口信息泄露",
  }))!;
  assert.equal(r.signals.observed, true);
  assert.equal(r.signals.reproducible, false);
  assert.equal(r.level, 1);
  assert.equal(r.level_name, "observed");
  assert.equal(r.next_level?.level, 2);
  assert.ok(r.next_level?.missing.some((m) => m.includes("可复现")));
});

test("L2：认证类只有 proof 流量缺 baseline，即使已独立复核也不能升级到 L4", () => {
  const r = buildMaturityFinding(idor({bindings: [proof], verification_status: "verified"}))!;
  assert.equal(r.level, 2);
  assert.equal(r.level_name, "reproducible");
  assert.equal(r.signals.differential, false);
  assert.equal(r.evidence_verdict, "needs_control");
  assert.ok(r.cautions.some((c) => c.includes("baseline")));
  assert.ok(r.next_level?.missing.some((m) => m.includes("必须补 baseline")));
});

test("L3/L4：认证类补 baseline 对照后 L3；再加独立复核（L4）", () => {
  const l3 = buildMaturityFinding(idor({bindings: [baseline, proof]}))!;
  assert.equal(l3.level, 3);
  assert.equal(l3.level_name, "differential");
  assert.ok(l3.reasons.some((s) => s.includes("L3 差分")));
  assert.equal(l3.next_level?.level, 4);
  assert.ok(l3.next_level?.missing.some((m) => m.includes("独立复核")));

  const l4 = buildMaturityFinding(idor({bindings: [baseline, proof], verification_status: "verified"}))!;
  assert.equal(l4.level, 4);
  assert.equal(l4.level_name, "independently_verified");
  assert.ok(l4.reasons.some((s) => s.includes("L4 独立复核")));
  assert.equal(l4.next_level?.level, 5);
  assert.ok(l4.next_level?.missing.some((m) => m.includes("独立复测")));
});

test("非认证类不强制 baseline：SSRF/注入有 proof 绑定并 verified 可直接到 L4", () => {
  const r = buildMaturityFinding(sqli({
    bindings: [{role: "proof", method: "GET", url: "/api/search", status: 500}],
    verification_status: "verified",
  }))!;
  assert.equal(r.requires_control, false);
  assert.equal(r.level, 4);
  assert.equal(r.level_name, "independently_verified");
  assert.equal(r.signals.differential, false);
  assert.equal(r.next_level?.level, 5);
});

test("L5：一次独立复测 reproduced；非 completed 复测不计入", () => {
  const r = buildMaturityFinding(idor({
    bindings: [baseline, proof], verification_status: "verified",
    retests: [
      {status: "completed", verdict: "reproduced", finished_at: "2026-12-26T10:00:00Z"},
      {status: "running", verdict: "reproduced", finished_at: "2026-12-26T11:00:00Z"},
      {status: "failed", verdict: "reproduced"},
      {status: "completed", verdict: "inconclusive", finished_at: "2026-12-26T09:00:00Z"},
    ],
  }))!;
  assert.equal(r.level, 5);
  assert.equal(r.level_name, "retest_reproduced");
  assert.equal(r.signals.retest_reproduced_count, 1);
  assert.equal(r.signals.retest_completed_count, 2);
  assert.deepEqual(r.retests, {total: 4, completed: 2, reproduced: 1, fixed: 0, inconclusive: 1, latest_verdict: "reproduced", latest_at: "2026-12-26T10:00:00.000Z"});
  assert.equal(r.next_level?.level, 6);
  assert.ok(r.next_level?.missing.some((m) => m.includes("再一次独立复测") || m.includes("再做一次")));
});

test("L6：两次独立复测 reproduced；next_level 为 null", () => {
  const r = buildMaturityFinding(idor({
    bindings: [baseline, proof], verification_status: "verified",
    retests: [
      {status: "completed", verdict: "reproduced", finished_at: "2026-12-26T10:00:00Z"},
      {status: "completed", verdict: "reproduced", finished_at: "2026-12-24T10:00:00Z"},
    ],
  }))!;
  assert.equal(r.level, 6);
  assert.equal(r.level_name, "durably_reproduced");
  assert.equal(r.next_level, null);
  assert.ok(r.reasons.some((s) => s.includes("L6 持久复现")));
});

test("修复确认：completed fixed 不增加复现次数，但 remediation_confirmed=true", () => {
  const r = buildMaturityFinding(idor({
    bindings: [baseline, proof], verification_status: "verified",
    retests: [{status: "completed", verdict: "fixed", finished_at: "2026-12-26T12:00:00Z"}],
  }))!;
  assert.equal(r.level, 4);
  assert.equal(r.signals.remediation_confirmed, true);
  assert.equal(r.retests.fixed, 1);
  assert.equal(r.retests.reproduced, 0);
  assert.ok(r.reasons.some((s) => s.includes("复测确认修复")));

  const fixedStatus = buildMaturityFinding(idor({status: "fixed", bindings: [baseline, proof], verification_status: "verified"}))!;
  assert.equal(fixedStatus.signals.remediation_confirmed, true);
});

test("汇总：等级分布、排序（低等级/高严重度优先）、报告就绪与持久数", () => {
  const inputs: MaturityFindingInput[] = [
    idor({finding_id: 81, severity: "critical", evidence: "已验证，确实存在", bindings: [], verification_status: "not_reviewed"}),
    idor({finding_id: 82, bindings: [baseline, proof], verification_status: "verified"}),
    idor({finding_id: 83, bindings: [baseline, proof], verification_status: "verified", retests: [
      {status: "completed", verdict: "reproduced"}, {status: "completed", verdict: "reproduced"},
    ]}),
    sqli({finding_id: 84, bindings: [{role: "proof", method: "GET", url: "/api/search", status: 500}], verification_status: "verified"}),
    {...idor({finding_id: 85}), status: "false_positive"},
    {...idor({finding_id: "bad"})},
  ];
  const report = buildVerificationMaturityReport(inputs, 2);
  assert.equal(report.summary.findings_in_scope, 5);
  assert.equal(report.summary.eligible, 4);
  assert.equal(report.summary.excluded, 1);
  assert.deepEqual(report.excluded.map((e) => e.finding_id), [85]);
  assert.equal(report.summary.level_counts.claimed, 1);
  assert.equal(report.summary.level_counts.independently_verified, 2);
  assert.equal(report.summary.report_ready, 3);
  assert.equal(report.summary.fully_durable, 1);
  assert.equal(report.summary.verified_findings, 3);
  assert.equal(report.summary.needs_control, 1);
  assert.equal(report.summary.returned, 2);
  assert.equal(report.summary.truncated, true);
  // 排序：L0(critical,81) → L2(82) → L4(84 非认证 proof+verified) → L6(83)
  assert.deepEqual(report.findings.map((f) => f.finding_id), [81, 82]);
  assert.ok(report.recommendations.some((r) => r.includes("L0/L1")));
  assert.ok(report.recommendations.some((r) => r.includes("baseline")));
  assert.ok(report.recommendations.some((r) => r.includes("不修改漏洞")));
  assert.equal(report.summary.average_level, 3.5);
});

test("空输入与截断上限保护", () => {
  const report = buildVerificationMaturityReport([]);
  assert.equal(report.summary.eligible, 0);
  assert.equal(report.summary.average_level, 0);
  assert.equal(report.summary.truncated, false);
  assert.deepEqual(report.findings, []);
  const one = buildVerificationMaturityReport([sqli()], 0);
  assert.equal(one.summary.returned, 1);
  assert.equal(one.findings.length, 1);
});
