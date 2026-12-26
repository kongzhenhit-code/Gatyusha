import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildEvidenceAuditFinding,
  buildEvidenceAuditReport,
  extractStatusCodes,
  isAuthClaim,
  type EvidenceAuditInput,
} from "../src/domains/findings/evidence-audit.ts";

const idorNoControl: EvidenceAuditInput = {
  finding_id: 21,
  vulnclass: "IDOR",
  name: "订单详情越权访问",
  severity: "high",
  status: "confirmed",
  summary: "未校验订单归属，可越权读取他人订单详情",
  evidence: "GET /api/orders/1001 -> 200，响应返回非本人订单详情",
  verification_status: "not_reviewed",
};

const idorProven: EvidenceAuditInput = {
  ...idorNoControl,
  finding_id: 22,
  verification_status: "verified",
  bindings: [
    {role: "baseline", method: "GET", url: "/api/orders/1000", status: 403, note: "他人账号访问"},
    {role: "proof", method: "GET", url: "/api/orders/1001", status: 200, note: "越权读取成功"},
  ],
};

const authTextControl: EvidenceAuditInput = {
  finding_id: 23,
  vulnclass: "未授权访问",
  name: "订单接口未授权访问",
  severity: "high",
  status: "confirmed",
  summary: "未携带 token 返回 401，携带 token 访问他人订单返回 200，可越权读取",
  evidence: "GET /api/orders/1001 未带 token 返回 401；携带用户A token 访问返回 200 和非本人订单",
  verification_status: "not_reviewed",
};

const unsupportedClaim: EvidenceAuditInput = {
  finding_id: 31,
  vulnclass: "SQL注入",
  name: "登录接口SQL注入可绕过认证",
  severity: "critical",
  status: "confirmed",
  summary: "可绕过登录并获取管理员数据",
  evidence: "已验证，确实存在漏洞",
  verification_status: "not_reviewed",
};

const claimConflict: EvidenceAuditInput = {
  finding_id: 32,
  vulnclass: "未授权访问",
  name: "管理后台未授权访问",
  severity: "high",
  status: "confirmed",
  summary: "未登录即可访问管理后台，获取全部用户数据",
  evidence: "直接访问 GET /admin 返回 401 Unauthorized，提示请先登录",
  verification_status: "not_reviewed",
};

const sqliWellDocumented: EvidenceAuditInput = {
  finding_id: 33,
  vulnclass: "SQL注入",
  name: "搜索接口报错注入",
  severity: "medium",
  status: "confirmed",
  summary: "q 参数存在报错注入，可读取数据库版本",
  evidence: "GET /api/search?q=1' -> HTTP/1.1 500 Internal Server Error，响应包含 SQL syntax error near '''",
  verification_status: "verified",
};

const jwtProofOnly: EvidenceAuditInput = {
  finding_id: 34,
  vulnclass: "JWT",
  name: "JWT alg=none 绕过认证",
  severity: "critical",
  status: "confirmed",
  summary: "接受 alg=none token，可越权访问接口",
  evidence: "使用伪造 Authorization: Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0. 访问受保护接口",
  verification_status: "verified",
  bindings: [{role: "proof", method: "GET", url: "/api/profile", status: 200, note: "伪造 token 通过"}],
};

test("状态码抽取只认带上下文的 HTTP 状态", () => {
  assert.deepEqual(extractStatusCodes("GET /api/orders/1001 -> 200，响应返回非本人订单"), [200]);
  assert.deepEqual(extractStatusCodes("未携带 token 返回 401；携带 token 返回 200"), [200, 401]);
  assert.deepEqual(extractStatusCodes("HTTP/1.1 500 Internal Server Error"), [500]);
  assert.deepEqual(extractStatusCodes("订单 2001 金额 300 元"), []);
});

test("认证/授权声明识别覆盖 IDOR、未授权访问、JWT 等写法，不误伤普通 SQL 注入", () => {
  assert.equal(isAuthClaim({vulnclass: "IDOR"}), true);
  assert.equal(isAuthClaim({vulnclass: "未授权访问"}), true);
  assert.equal(isAuthClaim({name: "JWT alg=none 绕过认证"}), true);
  assert.equal(isAuthClaim({vulnclass: "SQL注入", name: "搜索接口报错注入", summary: "可读取数据库版本"}), false);
});

test("IDOR 只有成功请求、缺少对照请求 → needs_control，并给出最小补证建议", () => {
  const audit = buildEvidenceAuditFinding(idorNoControl)!;
  assert.equal(audit.verdict, "needs_control");
  assert.equal(audit.requires_control, true);
  assert.equal(audit.signals.control, false);
  assert.equal(audit.signals.control_source, "none");
  assert.equal(audit.signals.observation, true);
  assert.equal(audit.signals.reproduction, true);
  assert.ok(audit.missing.includes("missing_control_baseline"));
  assert.ok(audit.missing.includes("no_bound_proof"));
  assert.ok(audit.score <= 69);
  assert.ok(audit.next_evidence.some((s) => s.includes("对照请求")));
  assert.ok(audit.reasons.some((s) => s.includes("缺少对照请求")));
});

test("同一条 IDOR 绑定 baseline + proof 流量并完成独立复核 → sufficient", () => {
  const audit = buildEvidenceAuditFinding(idorProven)!;
  assert.equal(audit.verdict, "sufficient");
  assert.equal(audit.score, 100);
  assert.equal(audit.signals.control_source, "structured_diff");
  assert.equal(audit.signals.control_diff.meaningful, true);
  assert.equal(audit.signals.control_diff.status_changed, true);
  assert.deepEqual(audit.bindings, {total: 2, baseline: 1, proof: 1, verification: 0, supporting: 0});
  assert.deepEqual(audit.missing, []);
  assert.deepEqual(audit.next_evidence, []);
});

test("证据文本中的对照比较（未带 token 401 vs 携带 token 200）可替代 baseline 绑定", () => {
  const audit = buildEvidenceAuditFinding(authTextControl)!;
  assert.equal(audit.verdict, "sufficient");
  assert.equal(audit.signals.control, true);
  assert.equal(audit.signals.control_source, "text_comparison");
  assert.deepEqual(audit.missing, ["no_bound_proof", "not_independently_verified"]);
});

test("摘要声称成功但证据只有结论性描述 → insufficient + unsupported_success_claim", () => {
  const audit = buildEvidenceAuditFinding(unsupportedClaim)!;
  assert.equal(audit.verdict, "insufficient");
  assert.equal(audit.signals.observation, false);
  assert.ok(audit.missing.includes("unsupported_success_claim"));
  assert.ok(audit.missing.includes("missing_observation"));
  assert.ok(audit.score <= 69);
  assert.ok(audit.next_evidence.some((s) => s.includes("实际观察")));
});

test("摘要声称未授权访问但证据只有 401 → insufficient + claim_evidence_conflict", () => {
  const audit = buildEvidenceAuditFinding(claimConflict)!;
  assert.equal(audit.verdict, "insufficient");
  assert.equal(audit.signals.claim_conflict, true);
  assert.deepEqual(audit.signals.status_codes, [401]);
  assert.ok(audit.missing.includes("claim_evidence_conflict"));
  assert.ok(audit.next_evidence.some((s) => s.includes("复核结论")));
});

test("非认证类漏洞的完整内联证据 + 独立复核 → sufficient；缺独立复核则 partial", () => {
  const verified = buildEvidenceAuditFinding(sqliWellDocumented)!;
  assert.equal(verified.verdict, "sufficient");
  assert.equal(verified.requires_control, false);
  assert.equal(verified.score, 81);
  const unverified = buildEvidenceAuditFinding({...sqliWellDocumented, verification_status: "not_reviewed"})!;
  assert.equal(unverified.verdict, "partial");
  assert.equal(unverified.score, 63);
  assert.ok(unverified.missing.includes("not_independently_verified"));
});

test("仅有 baseline 绑定、正文为“见附件” → insufficient（对照通过但无观察输出）", () => {
  const audit = buildEvidenceAuditFinding({
    finding_id: 35,
    vulnclass: "IDOR",
    name: "用户资料越权读取",
    summary: "可读取任意用户资料",
    evidence: "见附件",
    status: "confirmed",
    bindings: [{role: "baseline", method: "GET", url: "/api/users/2", status: 403}],
  })!;
  assert.equal(audit.verdict, "insufficient");
  assert.equal(audit.signals.control, true);
  assert.equal(audit.signals.observation, false);
  assert.ok(audit.missing.includes("missing_observation"));
  assert.ok(audit.missing.includes("unsupported_success_claim"));
  assert.ok(!audit.missing.includes("missing_control_baseline"));
});

test("引用真实且有 proof 流量、但缺少对照请求的 JWT 结论 → needs_control 且分数被压在 69 以下", () => {
  const audit = buildEvidenceAuditFinding(jwtProofOnly)!;
  assert.equal(audit.verdict, "needs_control");
  assert.equal(audit.signals.proof_binding, true);
  assert.equal(audit.signals.control, false);
  assert.ok(audit.score <= 69);
  assert.deepEqual(audit.missing, ["missing_control_baseline"]);
});

test("误报/重复/忽略状态被排除且不参与统计，非法 finding_id 被忽略", () => {
  const report = buildEvidenceAuditReport([
    idorNoControl,
    {...idorNoControl, finding_id: 41, status: "false_positive"},
    {...idorNoControl, finding_id: 42, status: "duplicate"},
    {...idorNoControl, finding_id: 43, status: "ignored"},
    {...idorNoControl, finding_id: "not-a-number"},
    {...idorNoControl, finding_id: 0},
  ]);
  assert.equal(report.summary.findings_in_scope, 4);
  assert.equal(report.summary.eligible, 1);
  assert.equal(report.summary.excluded, 3);
  assert.deepEqual(report.excluded.map((e) => e.finding_id), [41, 42, 43]);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0]!.finding_id, 21);
});

test("聚合统计、风险排序与上限截断", () => {
  const report = buildEvidenceAuditReport(
    [idorProven, sqliWellDocumented, idorNoControl, unsupportedClaim, claimConflict, jwtProofOnly],
    2,
  );
  assert.equal(report.summary.eligible, 6);
  assert.equal(report.summary.sufficient, 2);
  assert.equal(report.summary.needs_control, 2);
  assert.equal(report.summary.insufficient, 2);
  assert.equal(report.summary.partial, 0);
  assert.equal(report.summary.unsupported_success_claims, 1);
  assert.equal(report.summary.claim_conflicts, 1);
  assert.equal(report.summary.control_required, 4);
  assert.equal(report.summary.control_missing, 3);
  assert.equal(report.summary.returned, 2);
  assert.equal(report.summary.truncated, true);
  assert.deepEqual(report.findings.map((f) => f.finding_id), [31, 32]);
  assert.ok(report.findings.every((f) => f.verdict === "insufficient"));
  assert.ok(report.recommendations.some((r) => r.includes("对照请求")));
  assert.ok(report.recommendations.some((r) => r.includes("不自动判误报")));
});

test("空输入返回全零摘要且不抛错", () => {
  const report = buildEvidenceAuditReport([]);
  assert.equal(report.summary.findings_in_scope, 0);
  assert.equal(report.summary.average_score, 0);
  assert.equal(report.summary.truncated, false);
  assert.deepEqual(report.findings, []);
  assert.deepEqual(report.excluded, []);
});
