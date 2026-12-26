import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildEvidenceAuthenticityReport,
  parseEventTime,
  type AuthenticityFindingInput,
} from "../src/domains/findings/authenticity.ts";

const NOW = Date.parse("2026-12-27T00:00:00Z");
const at = (offsetMs: number) => new Date(NOW + offsetMs);

const intact = (over: Partial<AuthenticityFindingInput> = {}): AuthenticityFindingInput => ({
  finding_id: 1,
  vulnclass: "IDOR",
  name: "订单详情越权访问",
  summary: "可越权读取他人订单详情",
  evidence: "GET /api/orders/1001 返回他人订单数据",
  severity: "high",
  status: "confirmed",
  verification_status: "verified",
  evidence_version: 3,
  created_at: at(-3600_000),
  bindings: [
    { binding_id: 1, role: "baseline", snapshot_id: "snap-1", captured_at: NOW - 7200_000, created_at: at(-7000_000), url: "/api/orders/1000", method: "GET", status: 403, req_hash: "req-a", resp_hash: "resp-a" },
    { binding_id: 2, role: "proof", snapshot_id: "snap-2", captured_at: NOW - 7100_000, created_at: at(-6900_000), url: "/api/orders/1001", method: "GET", status: 200, req_hash: "req-b", resp_hash: "resp-b" },
  ],
  retests: [
    { id: 11, status: "completed", verdict: "reproduced", summary: "独立复测仍可越权", evidence: "GET /api/orders/2001 返回 200 并包含他人订单详情字段，对照请求同一接口返回 403，证据充分。", agent_key: "retester", conversation_id: 99, created_at: at(-5000_000), started_at: at(-4900_000), finished_at: at(-4800_000) },
  ],
  verifications: [{ id: 5, state: "verified", evidence_version: 3, summary: "独立复核通过", proof_ids: ["snap-2"], created_at: at(-6000_000), finished_at: at(-5900_000) }],
  ...over,
});

test("完整一致的证据链 → intact，无异常，给出通用建议", () => {
  const r = buildEvidenceAuthenticityReport([intact()], NOW);
  assert.equal(r.summary.eligible, 1);
  assert.equal(r.summary.intact, 1);
  assert.equal(r.summary.review, 0);
  assert.equal(r.findings[0]!.verdict, "intact");
  assert.deepEqual(r.findings[0]!.anomalies, []);
  assert.equal(r.findings[0]!.counts.baseline, 1);
  assert.equal(r.findings[0]!.counts.proof, 1);
  assert.equal(r.findings[0]!.counts.retests_completed, 1);
  assert.ok(r.recommendations[0]!.includes("未发现异常"));
  assert.ok(r.recommendations.some((x) => x.includes("不读取流量正文")));
});

test("绑定创建早于流量捕获 + 未来时间戳 → binding_before_capture / future_timestamp（high）", () => {
  const r = buildEvidenceAuthenticityReport([intact({
    bindings: [
      { binding_id: 1, role: "proof", snapshot_id: "snap-x", captured_at: NOW - 1000_000, created_at: at(-2000_000), req_hash: "r", resp_hash: "h" },
      { binding_id: 2, role: "baseline", snapshot_id: "snap-y", captured_at: NOW + 600_000, created_at: at(-100_000), req_hash: "r2", resp_hash: "h2" },
    ],
  })], NOW);
  const f = r.findings[0]!;
  assert.equal(f.verdict, "review");
  assert.ok(f.anomalies.some((a) => a.code === "binding_before_capture" && a.severity === "high"));
  assert.ok(f.anomalies.some((a) => a.code === "future_timestamp" && a.severity === "high"));
  assert.ok(r.recommendations.some((x) => x.includes("时间线异常")));
  assert.ok(r.recommendations.some((x) => x.includes("未来时间")));
});

test("复测完成早于开始 / 完成时间在未来 → retest_time_reversed + future_timestamp", () => {
  const r = buildEvidenceAuthenticityReport([intact({
    retests: [
      { id: 12, status: "completed", verdict: "reproduced", summary: "复测", evidence: "GET /api/orders/9 返回 200，包含他人订单详情字段，与对照 403 明显不同，证据充分。", agent_key: "retester", conversation_id: 99, started_at: at(-1000_000), finished_at: at(-2000_000) },
      { id: 13, status: "completed", verdict: "reproduced", summary: "复测", evidence: "GET /api/orders/8 返回 200，包含他人订单详情字段，与对照 403 明显不同，证据充分。", agent_key: "retester", conversation_id: 99, started_at: at(-100_000), finished_at: NOW + 600_000 },
    ],
  })], NOW);
  const codes = r.findings[0]!.anomalies.map((a) => a.code);
  assert.ok(codes.includes("retest_time_reversed"));
  assert.ok(r.findings[0]!.anomalies.some((a) => a.code === "future_timestamp" && a.detail.includes("复测#13")));
});

test("复测缺证据/缺会话/agent_key 非 retester → retest_evidence_missing + retest_without_conversation + retest_agent_unexpected", () => {
  const r = buildEvidenceAuthenticityReport([intact({
    retests: [
      { id: 21, status: "completed", verdict: "fixed", summary: "", evidence: "已修复", agent_key: "worker", conversation_id: null, started_at: at(-1000_000), finished_at: at(-900_000) },
    ],
  })], NOW);
  const f = r.findings[0]!;
  assert.equal(f.verdict, "review");
  assert.ok(f.anomalies.some((a) => a.code === "retest_evidence_missing" && a.severity === "medium"));
  assert.ok(f.anomalies.some((a) => a.code === "retest_without_conversation" && a.severity === "medium"));
  assert.ok(f.anomalies.some((a) => a.code === "retest_agent_unexpected" && a.severity === "low"));
  assert.equal(r.summary.stale_verifications, 0);
});

test("两条复测证据文本完全相同 → retest_duplicate_evidence", () => {
  const evidence = "GET /api/orders/3001 返回 200 并包含他人订单详情字段，对照请求返回 403，证据充分。";
  const r = buildEvidenceAuthenticityReport([intact({
    retests: [
      { id: 31, status: "completed", verdict: "reproduced", summary: "复测一", evidence, agent_key: "retester", conversation_id: 101, started_at: at(-2000_000), finished_at: at(-1900_000) },
      { id: 32, status: "completed", verdict: "reproduced", summary: "复测二", evidence: evidence.replace(/\s+/g, "  "), agent_key: "retester", conversation_id: 102, started_at: at(-1000_000), finished_at: at(-900_000) },
    ],
  })], NOW);
  const dup = r.findings[0]!.anomalies.find((a) => a.code === "retest_duplicate_evidence");
  assert.ok(dup);
  assert.ok(dup.detail.includes("复制粘贴"));
});

test("baseline 与 proof 哈希完全相同 → high；仅响应哈希相同 → medium", () => {
  const identical = buildEvidenceAuthenticityReport([intact({
    bindings: [
      { role: "baseline", snapshot_id: "s1", captured_at: NOW - 1000, created_at: at(-500), req_hash: "same-req", resp_hash: "same-resp" },
      { role: "proof", snapshot_id: "s2", captured_at: NOW - 900, created_at: at(-400), req_hash: "same-req", resp_hash: "same-resp" },
    ],
  })], NOW).findings[0]!;
  assert.ok(identical.anomalies.some((a) => a.code === "baseline_proof_identical" && a.severity === "high"));
  const sameResp = buildEvidenceAuthenticityReport([intact({
    bindings: [
      { role: "baseline", snapshot_id: "s1", captured_at: NOW - 1000, created_at: at(-500), req_hash: "req-1", resp_hash: "same-resp" },
      { role: "proof", snapshot_id: "s2", captured_at: NOW - 900, created_at: at(-400), req_hash: "req-2", resp_hash: "same-resp" },
    ],
  })], NOW).findings[0]!;
  assert.ok(sameResp.anomalies.some((a) => a.code === "baseline_proof_same_response" && a.severity === "medium"));
  assert.equal(sameResp.anomalies.some((a) => a.code === "baseline_proof_identical"), false);
});

test("同一 proof 快照/响应哈希用于两个漏洞 → 双方均标记 proof_evidence_reused，summary.proofs_reused=2", () => {
  const sharedProof = { role: "proof", snapshot_id: "shared-snap", captured_at: NOW - 1000, created_at: at(-500), req_hash: "req-p", resp_hash: "shared-resp" };
  const a = intact({ finding_id: 1, bindings: [sharedProof] });
  const b = intact({ finding_id: 2, bindings: [sharedProof] });
  const c = intact({ finding_id: 3, bindings: [{ role: "proof", snapshot_id: "unique-snap", captured_at: NOW - 1000, created_at: at(-500), req_hash: "req-u", resp_hash: "unique-resp" }] });
  const r = buildEvidenceAuthenticityReport([a, b, c], NOW);
  assert.equal(r.summary.proofs_reused, 2);
  for (const f of r.findings.filter((x) => x.finding_id === 1 || x.finding_id === 2)) {
    assert.equal(f.verdict, "review");
    const reused = f.anomalies.find((x) => x.code === "proof_evidence_reused")!;
    assert.ok(reused.detail.includes("shared-snap"));
    assert.ok(reused.detail.includes("shared-resp"));
  }
  assert.equal(r.findings.find((x) => x.finding_id === 3)!.verdict, "intact");
  assert.ok(r.recommendations.some((x) => x.includes("复用同一 proof 证据")));
});

test("复核状态与证据版本不一致 → stale_verification（缺记录 high；旧版本 high；状态未同步 medium）", () => {
  const missing = buildEvidenceAuthenticityReport([intact({
    verification_status: "verified",
    verifications: [],
    retests: [],
  })], NOW).findings[0]!;
  assert.equal(missing.verdict, "review");
  assert.ok(missing.anomalies.some((a) => a.code === "stale_verification" && a.severity === "high" && a.detail.includes("没有 state=verified")));

  const oldVersion = buildEvidenceAuthenticityReport([intact({
    evidence_version: 5,
    verifications: [{ id: 7, state: "verified", evidence_version: 3, created_at: at(-1000), finished_at: at(-900) }],
  })], NOW).findings[0]!;
  assert.ok(oldVersion.anomalies.some((a) => a.code === "stale_verification" && a.severity === "high" && a.detail.includes("旧证据版本")));

  const unsynced = buildEvidenceAuthenticityReport([intact({
    verification_status: "not_reviewed",
    verifications: [{ id: 8, state: "verified", evidence_version: 3, created_at: at(-1000), finished_at: at(-900) }],
  })], NOW).findings[0]!;
  assert.ok(unsynced.anomalies.some((a) => a.code === "stale_verification" && a.severity === "medium" && a.detail.includes("状态可能未同步")));
  const report = buildEvidenceAuthenticityReport([intact({ verification_status: "verified", verifications: [] })], NOW);
  assert.equal(report.summary.stale_verifications, 1);
  assert.equal(report.summary.anomalies_by_code.stale_verification, 1);
});

test("excluded 状态不参与；review 排在 intact 前；limit 截断；空输入安全", () => {
  const r = buildEvidenceAuthenticityReport([
    intact({ finding_id: 1 }),
    intact({
      finding_id: 2,
      verification_status: "verified",
      verifications: [],
      bindings: [{ role: "proof", snapshot_id: "unique-snap-2", captured_at: NOW - 1000, created_at: at(-500), req_hash: "req-2", resp_hash: "resp-2" }],
    }),
    intact({ finding_id: 3, status: "false_positive" }),
    intact({ finding_id: 4, status: "duplicate" }),
    intact({ finding_id: 5, status: "ignored" }),
  ], NOW, 1);
  assert.equal(r.summary.findings_in_scope, 5);
  assert.equal(r.summary.eligible, 2);
  assert.equal(r.summary.excluded, 3);
  assert.equal(r.summary.review, 1);
  assert.equal(r.summary.intact, 1);
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0]!.finding_id, 2);
  assert.equal(r.summary.truncated, true);
  assert.deepEqual(r.excluded.map((e) => e.finding_id).sort(), [3, 4, 5]);
  const empty = buildEvidenceAuthenticityReport([], NOW);
  assert.equal(empty.summary.eligible, 0);
  assert.equal(empty.findings.length, 0);
  assert.ok(empty.recommendations[0]!.includes("未发现异常"));
});

test("parseEventTime：支持毫秒/秒时间戳、ISO 字符串、Date，非法值返回 null", () => {
  assert.equal(parseEventTime("2026-12-27T00:00:00Z"), NOW);
  assert.equal(parseEventTime(NOW), NOW);
  assert.equal(parseEventTime(NOW / 1000), NOW);
  assert.equal(parseEventTime(new Date(NOW)), NOW);
  assert.equal(parseEventTime("not-a-date"), null);
  assert.equal(parseEventTime(null), null);
  assert.equal(parseEventTime(0), null);
});
