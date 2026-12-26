import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildClaimGroundingFinding,
  buildClaimGroundingReport,
  type ClaimGroundingFindingInput,
} from "../src/domains/findings/claim-grounding.ts";

const base = (over: Partial<ClaimGroundingFindingInput> = {}): ClaimGroundingFindingInput => ({
  finding_id: 701,
  vulnclass: "信息泄露",
  name: "订单接口泄露余额",
  summary: "订单 1000 的接口返回余额 200 元",
  evidence: "GET /api/orders/1000 返回 HTTP 200，响应包含余额 200 元字段，与登记数据一致。",
  severity: "medium",
  status: "confirmed",
  verification_status: "verified",
  report: "",
  report_quality: {},
  bindings: [],
  ...over,
});

test("数字均能在证据中核对、无绝对化量词、无执行声明 → grounded", () => {
  const r = buildClaimGroundingFinding(base()).result!;
  assert.equal(r.verdict, "grounded");
  const byId = Object.fromEntries(r.checks.map((c) => [c.id, c.passed]));
  assert.equal(byId.numeric_support, true);
  assert.equal(byId.scope_quantifier, true);
  assert.equal(byId.execution_claim_support, true);
  assert.deepEqual(r.signals.ungrounded_numbers, []);
});

test("结论数字在证据中找不到依据 → needs_qualification + ungrounded_numbers", () => {
  const r = buildClaimGroundingFinding(base({
    summary: "接口泄露 5000 条用户记录，影响 300 个租户",
    evidence: "GET /api/users 返回 HTTP 200，响应包含少量用户字段。",
  })).result!;
  assert.equal(r.verdict, "needs_qualification");
  const numeric = r.checks.find((c) => c.id === "numeric_support")!;
  assert.equal(numeric.passed, false);
  assert.ok(r.signals.ungrounded_numbers.includes("5000条"));
  assert.ok(r.signals.ungrounded_numbers.includes("300个"));
  assert.ok(r.cautions.some((c) => c.includes("找不到依据")));
  assert.ok(r.next_checks.some((c) => c.includes("实际观察到的值")));
});

test("绝对化量词“任意用户”缺跨主体证据 → overclaim_scope；补充限定表述或另一账号证据则通过", () => {
  const overclaim = buildClaimGroundingFinding(base({
    vulnclass: "IDOR",
    name: "订单越权访问",
    summary: "可越权访问任意用户订单详情",
    evidence: "GET /api/orders/1001 返回 HTTP 200，包含订单详情字段。",
  })).result!;
  assert.equal(overclaim.verdict, "needs_qualification");
  const scope = overclaim.checks.find((c) => c.id === "scope_quantifier")!;
  assert.equal(scope.passed, false);
  assert.ok(overclaim.signals.scope_quantifiers.some((q) => q.includes("任意用户")));
  assert.ok(overclaim.cautions.some((c) => c.includes("绝对化量词")));

  const limited = buildClaimGroundingFinding(base({
    vulnclass: "IDOR",
    name: "订单越权访问",
    summary: "可越权访问任意用户订单详情",
    evidence: "GET /api/orders/1001 返回 HTTP 200，包含订单详情字段。",
    report: "## 影响边界\n本次测试仅验证当前测试账号可访问该订单，未验证其他账号。",
  })).result!;
  assert.equal(limited.checks.find((c) => c.id === "scope_quantifier")!.passed, true);

  const broad = buildClaimGroundingFinding(base({
    vulnclass: "IDOR",
    name: "订单越权访问",
    summary: "可越权访问任意用户订单详情",
    evidence: "使用另一账号 1002 复现，GET /api/orders/1001 返回 HTTP 200，包含他人订单详情，两个账号均验证成功。",
  })).result!;
  assert.equal(broad.checks.find((c) => c.id === "scope_quantifier")!.passed, true);
  assert.ok(broad.checks.find((c) => c.id === "scope_quantifier")!.detail.includes("跨主体"));
});

test("声称 RCE/命令执行但无执行输出与 proof 流量 → unverified_execution_claim；补输出或 proof 通过", () => {
  const unverified = buildClaimGroundingFinding(base({
    vulnclass: "RCE",
    name: "上传接口导致远程代码执行",
    summary: "上传文件后远程代码执行成功",
    evidence: "POST /api/upload 返回 HTTP 200，提示上传成功。",
  })).result!;
  assert.equal(unverified.verdict, "needs_qualification");
  assert.equal(unverified.signals.execution_claims, true);
  assert.equal(unverified.checks.find((c) => c.id === "execution_claim_support")!.passed, false);
  assert.ok(unverified.cautions.some((c) => c.includes("利用成功幻觉")));

  const withOutput = buildClaimGroundingFinding(base({
    vulnclass: "RCE",
    name: "上传接口导致远程代码执行",
    summary: "上传文件后远程代码执行成功",
    evidence: "POST /api/upload 返回 HTTP 200；随后执行 whoami，命令输出 uid=33(www-data) gid=33(www-data)。",
  })).result!;
  assert.equal(withOutput.checks.find((c) => c.id === "execution_claim_support")!.passed, true);

  const withProof = buildClaimGroundingFinding(base({
    vulnclass: "命令执行",
    name: "参数注入命令执行",
    summary: "ping 参数可执行任意命令",
    evidence: "POST /api/ping 返回 200，响应回显了命令结果。",
    bindings: [{ role: "proof", method: "POST", url: "/api/ping" }],
  })).result!;
  assert.equal(withProof.checks.find((c) => c.id === "execution_claim_support")!.passed, true);
  assert.equal(withProof.signals.has_bound_proof, true);
});

test("报告证据章节与登记证据几乎无重合 → advisory 检查不通过，但 verdict 仍可由必需项决定", () => {
  const r = buildClaimGroundingFinding(base({
    evidence: "GET /api/orders/1000 返回 HTTP 200，响应包含余额 200 元字段",
    report: "## 证据\n完全无关的另一组数据：用户列表返回 500 错误。\n## 影响边界\n无。",
  })).result!;
  const alignment = r.checks.find((c) => c.id === "report_evidence_alignment")!;
  assert.equal(alignment.required, false);
  assert.equal(alignment.passed, false);
  assert.ok(alignment.detail.includes("几乎无重合"));
  // 必需项：summary 数字 1000/200 仍在 evidence 中 → grounded
  assert.equal(r.verdict, "grounded");
  assert.ok(r.cautions.some((c) => c.includes("报告“证据”章节")));
});

test("report_quality.evidence 可作为数字依据；待处理/误报等被排除", () => {
  const r = buildClaimGroundingFinding(base({
    summary: "退款后余额变为 500 元",
    evidence: "",
    report_quality: { evidence: "退款接口返回 200，账户余额由 0 元变为 500 元" },
  })).result!;
  assert.equal(r.checks.find((c) => c.id === "numeric_support")!.passed, true);
  const excluded = buildClaimGroundingFinding(base({ finding_id: 702, status: "pending" }));
  assert.equal(excluded.result, null);
  assert.ok(excluded.excluded?.reason.includes("pending"));
});

test("排序、汇总、截断与空输入", () => {
  const report = buildClaimGroundingReport([
    base({ finding_id: 801 }),
    base({ finding_id: 802, summary: "泄露 9999 条记录", evidence: "GET /api/x 返回 200" }),
    base({ finding_id: 803, summary: "可访问任意用户数据", evidence: "GET /api/y 返回 200 数据" }),
    base({ finding_id: 804, vulnclass: "RCE", name: "命令执行", summary: "远程代码执行成功", evidence: "GET /api/z 返回 200" }),
    base({ finding_id: 805, status: "false_positive" }),
  ]);
  assert.equal(report.summary.findings_in_scope, 5);
  assert.equal(report.summary.eligible, 4);
  assert.equal(report.summary.excluded, 1);
  assert.equal(report.summary.grounded, 1);
  assert.equal(report.summary.needs_qualification, 3);
  assert.equal(report.summary.ungrounded_numbers, 1);
  assert.equal(report.summary.overclaim_scope, 1);
  assert.equal(report.summary.unverified_execution_claims, 1);
  assert.equal(report.findings[0]!.verdict, "needs_qualification");
  assert.equal(report.findings[report.findings.length - 1]!.finding_id, 801);
  const truncated = buildClaimGroundingReport([
    base({ finding_id: 901 }),
    base({ finding_id: 902 }),
  ], 1);
  assert.equal(truncated.findings.length, 1);
  assert.equal(truncated.summary.truncated, true);
  const empty = buildClaimGroundingReport([]);
  assert.equal(empty.summary.eligible, 0);
  assert.ok(empty.recommendations.some((x) => x.includes("没有进入结论-证据一致性审计")));
  assert.ok(empty.limits.length >= 3);
});
