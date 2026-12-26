import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildTaskAuditSummary,
  type TaskAuditFindingInput,
} from "../src/domains/findings/task-audit.ts";

const NOW = Date.parse("2026-12-27T00:00:00Z");
const at = (offsetMs: number) => new Date(NOW + offsetMs).toISOString();
const DAY = 86_400_000;

const base = (over: Partial<TaskAuditFindingInput> = {}): TaskAuditFindingInput => ({
  finding_id: 1,
  vulnclass: "SQL注入",
  name: "搜索接口报错注入",
  summary: "q 参数可触发数据库报错",
  evidence: "GET /api/search?q=1' -> HTTP/1.1 500 Internal Server Error, SQL syntax error",
  severity: "high",
  status: "fixed",
  verification_status: "verified",
  evidence_version: 3,
  report_evidence_version: 3,
  report_status: "completed",
  created_at: at(-3600_000),
  report: "",
  report_quality: {},
  bindings: [
    {binding_id: 1, role: "proof", snapshot_id: 11, method: "GET", url: "http://t/api/search?q=1", status: 500, req_hash: "a", resp_hash: "b", req_len: 40, resp_len: 120, captured_at: at(-7200_000)},
    {binding_id: 2, role: "baseline", snapshot_id: 12, method: "GET", url: "http://t/api/search?q=2", status: 200, req_hash: "c", resp_hash: "d", req_len: 40, resp_len: 80, captured_at: at(-7200_000)},
  ],
  retests: [],
  verifications: [],
  ...over,
});

test("记录锚定声明不符进入任务级摘要：record_claim_mismatch + record_claim_verdict", () => {
  const s = buildTaskAuditSummary([
    base({
      finding_id: 1,
      report: "漏洞已修复，建议关闭工单。",
      retests: [{id: 5, status: "completed", verdict: "reproduced", summary: "复测仍可注入", finished_at: at(-DAY)}],
    }),
    base({
      finding_id: 2,
      report: "漏洞已修复，复测确认。",
      retests: [{id: 6, status: "completed", verdict: "fixed", summary: "修复后不再触发", finished_at: at(-DAY)}],
    }),
  ], 100, NOW);
  const flagged = s.findings.find((f) => f.finding_id === 1)!;
  const ok = s.findings.find((f) => f.finding_id === 2)!;
  assert.equal(flagged.record_claim_verdict, "record_anchored_mismatch");
  assert.ok(flagged.flags.includes("record_claim_mismatch"));
  assert.ok(!flagged.flags.includes("record_claim_stale"));
  assert.ok(flagged.next_actions.some((a) => a.includes("逐字段核对引用记录")));
  assert.equal(ok.record_claim_verdict, "consistent");
  assert.ok(!ok.flags.includes("record_claim_mismatch"));
  assert.ok(!ok.flags.includes("record_claim_stale"));
  assert.equal(s.summary.by_flag.record_claim_mismatch, 1);
  assert.equal(s.summary.by_flag.record_claim_stale ?? 0, 0);
});

test("仅报告基于旧证据版本（无文本声明）→ record_claim_stale 低权重提醒；全部一致时无相关 flag", () => {
  const s = buildTaskAuditSummary([
    base({finding_id: 10, report: "", report_evidence_version: 2, evidence_version: 3}),
    base({
      finding_id: 11,
      report: "漏洞已修复。",
      report_evidence_version: 3,
      evidence_version: 3,
      retests: [{id: 7, status: "completed", verdict: "fixed", finished_at: at(-2 * DAY)}],
    }),
  ], 100, NOW);
  const stale = s.findings.find((f) => f.finding_id === 10)!;
  assert.equal(stale.record_claim_verdict, "no_claims");
  assert.ok(stale.flags.includes("record_claim_stale"));
  assert.ok(!stale.flags.includes("record_claim_mismatch"));
  const clean = s.findings.find((f) => f.finding_id === 11)!;
  assert.equal(clean.record_claim_verdict, "consistent");
  assert.ok(!clean.flags.includes("record_claim_stale"));
  assert.ok(!clean.flags.includes("record_claim_mismatch"));
  assert.equal(s.summary.by_flag.record_claim_stale, 1);
});
