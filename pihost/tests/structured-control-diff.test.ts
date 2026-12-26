import assert from "node:assert/strict";
import { test } from "node:test";
import { buildEvidenceAuditFinding, type EvidenceAuditInput } from "../src/domains/findings/evidence-audit.ts";
import { buildMaturityFinding } from "../src/domains/findings/maturity.ts";

const idor = (over: Partial<EvidenceAuditInput> = {}): EvidenceAuditInput => ({
  finding_id: 701,
  vulnclass: "IDOR",
  name: "订单详情越权访问",
  summary: "可越权读取他人订单详情",
  evidence: "GET /api/orders/1001 返回他人订单详情数据",
  severity: "high",
  status: "confirmed",
  verification_status: "not_reviewed",
  ...over,
});

test("baseline 与 proof 状态码相同且响应哈希相同 → 对照无效（needs_control）", () => {
  const a = buildEvidenceAuditFinding(idor({
    bindings: [
      { role: "baseline", method: "GET", url: "/api/orders/1000", status: 200, resp_hash: "same-hash", resp_len: 128 },
      { role: "proof", method: "GET", url: "/api/orders/1001", status: 200, resp_hash: "same-hash", resp_len: 128 },
    ],
  }))!;
  assert.equal(a.signals.control, false);
  assert.equal(a.signals.control_source, "none");
  assert.equal(a.signals.control_diff.comparable, true);
  assert.equal(a.signals.control_diff.identical, true);
  assert.equal(a.signals.control_diff.meaningful, false);
  assert.equal(a.verdict, "needs_control");
  assert.ok(a.missing.includes("missing_control_baseline"));
  assert.ok(a.reasons.some((r) => r.includes("完全一致")));
  assert.ok(a.next_evidence.some((s) => s.includes("完全相同")));
});

test("仅有响应长度相同且无哈希 → 也判为对照无效", () => {
  const a = buildEvidenceAuditFinding(idor({
    bindings: [
      { role: "baseline", method: "GET", url: "/api/orders/1000", status: 403, resp_len: 64 },
      { role: "proof", method: "GET", url: "/api/orders/1001", status: 403, resp_len: 64 },
    ],
  }))!;
  assert.equal(a.signals.control_diff.identical, true);
  assert.equal(a.signals.control, false);
  assert.equal(a.verdict, "needs_control");
});

test("状态码相同但响应哈希不同 → 结构化差分有效（structured_diff / sufficient）", () => {
  const a = buildEvidenceAuditFinding(idor({
    bindings: [
      { role: "baseline", method: "GET", url: "/api/orders/1000", status: 200, resp_hash: "hash-a", resp_len: 100 },
      { role: "proof", method: "GET", url: "/api/orders/1001", status: 200, resp_hash: "hash-b", resp_len: 180 },
    ],
  }))!;
  assert.equal(a.signals.control, true);
  assert.equal(a.signals.control_source, "structured_diff");
  assert.equal(a.signals.control_diff.meaningful, true);
  assert.equal(a.signals.control_diff.resp_hash_equal, false);
  assert.equal(a.signals.control_diff.resp_len_delta, 80);
  assert.equal(a.verdict, "sufficient");
  assert.ok(a.reasons.some((r) => r.includes("响应哈希不同") && r.includes("响应长度差 80")));
});

test("状态码 403→200 差异 → structured_diff 且成熟度 L3 理由为结构化响应差异", () => {
  const input = idor({
    bindings: [
      { role: "baseline", method: "GET", url: "/api/orders/1000", status: 403 },
      { role: "proof", method: "GET", url: "/api/orders/1001", status: 200 },
    ],
  });
  const a = buildEvidenceAuditFinding(input)!;
  assert.equal(a.signals.control_source, "structured_diff");
  assert.equal(a.signals.control_diff.status_changed, true);
  assert.equal(a.signals.control_diff.baseline_status, 403);
  assert.equal(a.signals.control_diff.proof_status, 200);
  const m = buildMaturityFinding({ ...input, bindings: input.bindings })!;
  assert.equal(m.level, 3);
  assert.ok(m.reasons.some((r) => r.includes("baseline 与 proof 结构化响应差异")));
});

test("无快照元数据时保持 baseline_binding；对照无效但证据文本有对照时退回 text_comparison", () => {
  const plain = buildEvidenceAuditFinding(idor({
    bindings: [
      { role: "baseline", method: "GET", url: "/api/orders/1000", status: 403 },
      { role: "proof", method: "GET", url: "/api/orders/1001", status: 200 },
    ],
  }))!;
  assert.notEqual(plain.signals.control_source, "baseline_binding"); // statuses differ → structured_diff
  const noMeta = buildEvidenceAuditFinding(idor({
    bindings: [
      { role: "baseline", method: "GET", url: "/api/orders/1000" },
      { role: "proof", method: "GET", url: "/api/orders/1001" },
    ],
  }))!;
  assert.equal(noMeta.signals.control_source, "baseline_binding");
  assert.equal(noMeta.signals.control_diff.comparable, false);

  const textFallback = buildEvidenceAuditFinding(idor({
    summary: "未带 token 返回 401，携带 token 返回 200，可越权读取",
    evidence: "GET /api/orders/1001 未带 token 返回 401；携带 token 访问返回 200 和非本人订单",
    bindings: [
      { role: "baseline", method: "GET", url: "/api/orders/1000", status: 200, resp_hash: "same", resp_len: 10 },
      { role: "proof", method: "GET", url: "/api/orders/1001", status: 200, resp_hash: "same", resp_len: 10 },
    ],
  }))!;
  assert.equal(textFallback.signals.control_diff.identical, true);
  assert.equal(textFallback.signals.control, true);
  assert.equal(textFallback.signals.control_source, "text_comparison");
});
