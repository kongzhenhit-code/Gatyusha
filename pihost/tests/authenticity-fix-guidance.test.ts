import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ANOMALY_FIXES,
  buildEvidenceAuthenticityReport,
  type AuthenticityFindingInput,
} from "../src/domains/findings/authenticity.ts";

const NOW = Date.parse("2026-12-27T00:00:00Z");
const at = (offsetMs: number) => new Date(NOW + offsetMs).toISOString();

const base = (over: Partial<AuthenticityFindingInput> = {}): AuthenticityFindingInput => ({
  finding_id: 801,
  vulnclass: "SQL注入",
  name: "搜索接口报错注入",
  summary: "q 参数可报错注入",
  evidence: "GET /api/search?q=1 -> 500 SQL syntax error",
  severity: "high",
  status: "confirmed",
  verification_status: "verified",
  evidence_version: 3,
  created_at: at(-3_600_000),
  bindings: [{ binding_id: 1, role: "proof", snapshot_id: "snap-1", captured_at: NOW - 2_000_000, created_at: at(-1_900_000), resp_hash: "hash-1" }],
  retests: [],
  verifications: [{ id: 5, state: "verified", evidence_version: 3, summary: "独立复核通过", created_at: at(-1_800_000), finished_at: at(-1_700_000) }],
  ...over,
});

test("完整一致的证据链 → next_checks 为空", () => {
  const f = buildEvidenceAuthenticityReport([base()], NOW).findings[0]!;
  assert.equal(f.verdict, "intact");
  assert.deepEqual(f.next_checks, []);
});

test("stale_verification 三种子情形给出不同最小修复指引", () => {
  const noRecord = buildEvidenceAuthenticityReport(
    [base({ finding_id: 811, verifications: [] })],
    NOW,
  ).findings[0]!;
  const noRecordAnomaly = noRecord.anomalies.find((a) => a.code === "stale_verification")!;
  assert.ok(noRecordAnomaly.fix.includes("发起并完成一次独立复核"));
  assert.ok(noRecord.next_checks.includes(noRecordAnomaly.fix));

  const oldVersion = buildEvidenceAuthenticityReport(
    [base({ finding_id: 812, verifications: [{ id: 6, state: "verified", evidence_version: 2, summary: "旧版本复核" }] })],
    NOW,
  ).findings[0]!;
  const oldAnomaly = oldVersion.anomalies.find((a) => a.code === "stale_verification")!;
  assert.ok(oldAnomaly.fix.includes("重新发起独立复核"));
  assert.notEqual(oldAnomaly.fix, noRecordAnomaly.fix);

  const unsynced = buildEvidenceAuthenticityReport(
    [base({ finding_id: 813, verification_status: "not_reviewed" })],
    NOW,
  ).findings[0]!;
  const unsyncedAnomaly = unsynced.anomalies.find((a) => a.code === "stale_verification")!;
  assert.ok(unsyncedAnomaly.fix.includes("更新为 verified"));
  assert.notEqual(unsyncedAnomaly.fix, noRecordAnomaly.fix);
  assert.notEqual(unsyncedAnomaly.fix, oldAnomaly.fix);
});

test("baseline 与 proof 完全相同 → 指引提示更换对照并用 diff_finding_traffic", () => {
  const f = buildEvidenceAuthenticityReport([
    base({
      finding_id: 821,
      bindings: [
        { binding_id: 1, role: "baseline", snapshot_id: "snap-b", captured_at: NOW - 2_000_000, created_at: at(-1_900_000), req_hash: "req-x", resp_hash: "resp-x" },
        { binding_id: 2, role: "proof", snapshot_id: "snap-p", captured_at: NOW - 1_500_000, created_at: at(-1_400_000), req_hash: "req-x", resp_hash: "resp-x" },
      ],
    }),
  ], NOW).findings[0]!;
  const a = f.anomalies.find((x) => x.code === "baseline_proof_identical")!;
  assert.equal(a.fix, ANOMALY_FIXES.baseline_proof_identical);
  assert.ok(a.fix.includes("diff_finding_traffic"));
  assert.ok(f.next_checks.some((c) => c.includes("diff_finding_traffic")));
});

test("复测缺会话 + agent_key 非 retester → 各自指引去重出现在 next_checks", () => {
  const f = buildEvidenceAuthenticityReport([
    base({
      finding_id: 831,
      retests: [{
        id: 11,
        status: "completed",
        verdict: "reproduced",
        summary: "复测仍可复现",
        evidence: "GET /api/search?q=1 -> HTTP 500 SQL syntax error，与报告证据一致，确认复测复现",
        agent_key: "worker",
        conversation_id: 0,
        created_at: at(-1_200_000),
        started_at: at(-1_100_000),
        finished_at: at(-1_000_000),
      }],
    }),
  ], NOW).findings[0]!;
  const codes = f.anomalies.map((a) => a.code);
  assert.ok(codes.includes("retest_without_conversation"));
  assert.ok(codes.includes("retest_agent_unexpected"));
  for (const a of f.anomalies) assert.ok(a.fix.length >= 10);
  assert.equal(new Set(f.next_checks).size, f.next_checks.length);
  assert.ok(f.next_checks.length <= 6);
  assert.ok(f.next_checks.some((c) => c.includes("conversation_id")));
  assert.ok(f.next_checks.some((c) => c.includes("retester")));
});
