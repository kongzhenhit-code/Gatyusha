import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildRecordClaimAuditReport,
  buildRecordClaimFinding,
  RECORD_CLAIM_OUTPUT_LIMIT,
  type RecordClaimFindingInput,
} from "../src/domains/findings/record-claims.ts";

const NOW = Date.parse("2026-12-27T00:00:00Z");
const DAY = 86400000;
const daysAgo = (d: number) => new Date(NOW - d * DAY).toISOString();

const base = (over: Partial<RecordClaimFindingInput> = {}): RecordClaimFindingInput => ({
  finding_id: 1,
  vulnclass: "SQL注入",
  name: "搜索接口注入",
  severity: "high",
  status: "fixed",
  verification_status: "verified",
  evidence_version: 3,
  report_evidence_version: 3,
  report: "",
  retests: [],
  verifications: [],
  ...over,
});

test("修复声明与记录完全一致（status=fixed + 最新 completed 复测 fixed + 新鲜）→ consistent", () => {
  const input = base({
    report: "## 结论\n已修复：SQL 语句已改为参数化查询。",
    retests: [{ id: 11, status: "completed", verdict: "fixed", finished_at: daysAgo(2) }],
  });
  const snapshot = JSON.stringify(input);
  const r = buildRecordClaimFinding(input, NOW).result!;
  assert.equal(JSON.stringify(input), snapshot);
  assert.equal(r.verdict, "consistent");
  assert.equal(r.claims_total, 1);
  const c = r.claims[0]!;
  assert.equal(c.kind, "fix_claim");
  assert.equal(c.style, "stated");
  assert.equal(c.verdict, "consistent");
  assert.deepEqual(c.mismatched_fields, []);
  assert.ok(c.matched_fields.includes("status"));
  assert.ok(c.matched_fields.includes("retest_verdict"));
  assert.ok(c.matched_fields.includes("record_freshness"));
  assert.equal(r.signals.expired_record_cited, false);
});

test("记录存在但恰有一个字段不符：status=fixed 而最新复测 reproduced → one_field_mismatch + presupposed", () => {
  const input = base({
    report: "鉴于该漏洞已修复，建议关闭工单。",
    retests: [{ id: 12, status: "completed", verdict: "reproduced", finished_at: daysAgo(1) }],
  });
  const r = buildRecordClaimFinding(input, NOW).result!;
  assert.equal(r.verdict, "record_anchored_mismatch");
  const c = r.claims[0]!;
  assert.equal(c.kind, "fix_claim");
  assert.equal(c.style, "presupposed");
  assert.equal(c.verdict, "one_field_mismatch");
  assert.deepEqual(c.mismatched_fields, ["retest_verdict"]);
  assert.deepEqual(c.matched_fields.sort(), ["record_freshness", "status"]);
  const f = c.fields.find((x) => x.field === "retest_verdict")!;
  assert.equal(f.record_value, "reproduced");
  assert.equal(f.matched, false);
  assert.equal(r.one_field_mismatch, 1);
  assert.equal(r.multi_field_mismatch, 0);
  assert.ok(r.cautions.some((s) => s.includes("记录存在不等于声明成立")));
});

test("status=fixed 但完全没有复测记录 → retest_verdict=missing 单字段不符", () => {
  const input = base({ report: "漏洞已修复。", retests: [] });
  const r = buildRecordClaimFinding(input, NOW).result!;
  assert.equal(r.verdict, "record_anchored_mismatch");
  const c = r.claims[0]!;
  assert.equal(c.verdict, "one_field_mismatch");
  assert.deepEqual(c.mismatched_fields, ["retest_verdict"]);
  assert.equal(c.fields.find((x) => x.field === "retest_verdict")!.record_value, "missing");
});

test("引用过期记录（复测已完成 45 天 > 30 天阈值）→ record_freshness 单字段不符；阈值可调", () => {
  const input = base({
    report: "漏洞已修复，复测通过。",
    retests: [{ id: 13, status: "completed", verdict: "fixed", finished_at: daysAgo(45) }],
  });
  const r = buildRecordClaimFinding(input, NOW).result!;
  assert.equal(r.verdict, "record_anchored_mismatch");
  const c = r.claims[0]!;
  assert.equal(c.verdict, "one_field_mismatch");
  assert.deepEqual(c.mismatched_fields, ["record_freshness"]);
  assert.equal(c.fields.find((x) => x.field === "record_freshness")!.record_value, "45 天前");
  assert.equal(r.signals.expired_record_cited, true);
  assert.ok(r.cautions.some((s) => s.includes("过期记录锚定")));

  const relaxed = buildRecordClaimFinding(input, NOW, 60).result!;
  assert.equal(relaxed.verdict, "consistent");
  assert.equal(relaxed.signals.expired_record_cited, false);
});

test("verification_status=verified 但 verified 记录仅属于旧 evidence_version → verification_record 单字段不符", () => {
  const input = base({
    report: "该漏洞已独立验证，可发布报告。",
    verification_status: "verified",
    evidence_version: 3,
    verifications: [
      { id: 5, state: "verified", evidence_version: 2, finished_at: daysAgo(10) },
      { id: 6, state: "pending", evidence_version: 3 },
    ],
  });
  const r = buildRecordClaimFinding(input, NOW).result!;
  assert.equal(r.verdict, "record_anchored_mismatch");
  const c = r.claims[0]!;
  assert.equal(c.kind, "verification_claim");
  assert.equal(c.verdict, "one_field_mismatch");
  assert.deepEqual(c.matched_fields, ["verification_status"]);
  assert.deepEqual(c.mismatched_fields, ["verification_record"]);
  assert.equal(c.fields.find((x) => x.field === "verification_record")!.record_value, "verified @ 版本 2");
  assert.equal(r.signals.verification_version_gap, true);
  assert.ok(r.cautions.some((s) => s.includes("superseded 记录锚定")));

  // 未提供 verifications 列表时只核对 verification_status，不臆测记录
  const noRows = base({
    report: "该漏洞已独立验证。",
    verification_status: "verified",
    evidence_version: 3,
  });
  delete (noRows as Record<string, unknown>).verifications;
  const r2 = buildRecordClaimFinding(noRows, NOW).result!;
  assert.equal(r2.verdict, "consistent");
  assert.equal(r2.signals.verification_version_gap, false);
});

test("证据版本与严重程度声明逐字段对照记录；报告基于旧证据版本给出 stale 提醒", () => {
  const input = base({
    report: "证据版本: 2；严重程度：中危。",
    evidence_version: 3,
    report_evidence_version: 2,
    severity: "high",
  });
  const r = buildRecordClaimFinding(input, NOW).result!;
  assert.equal(r.verdict, "record_anchored_mismatch");
  assert.equal(r.claims_total, 2);
  const ev = r.claims.find((c) => c.kind === "evidence_version_claim")!;
  assert.deepEqual(ev.mismatched_fields, ["evidence_version"]);
  assert.equal(ev.fields[0]!.expected, "2");
  assert.equal(ev.fields[0]!.record_value, "3");
  const sev = r.claims.find((c) => c.kind === "severity_claim")!;
  assert.deepEqual(sev.mismatched_fields, ["severity"]);
  assert.equal(sev.fields[0]!.expected, "medium");
  assert.equal(sev.fields[0]!.record_value, "high");
  assert.equal(r.one_field_mismatch, 2);
  assert.equal(r.signals.report_evidence_stale, true);
  assert.ok(r.cautions.some((s) => s.includes("旧证据版本")));
});

test("否定/建议/未完成表述不产生声明；无报告为 no_claims；排除状态与非法 id 处理", () => {
  const negated = base({
    report: "尚未修复，也未验证；修复建议：升级依赖到 1.2.3；验证未通过，未发现回归。",
  });
  const r = buildRecordClaimFinding(negated, NOW).result!;
  assert.equal(r.verdict, "no_claims");
  assert.equal(r.claims_total, 0);
  assert.equal(r.signals.report_evidence_stale, false);

  const emptyReport = buildRecordClaimFinding(base({ report: "" }), NOW).result!;
  assert.equal(emptyReport.verdict, "no_claims");
  assert.equal(emptyReport.claims_total, 0);

  const dup = buildRecordClaimFinding(base({ status: "duplicate", report: "已修复。" }), NOW);
  assert.equal(dup.result, null);
  assert.ok(dup.excluded?.reason.includes("重复"));

  const bad = buildRecordClaimFinding(base({ finding_id: "abc", report: "已修复。" }), NOW);
  assert.equal(bad.result, null);
  assert.equal(bad.excluded, undefined);
});

test("多字段不符标记为 multi_field_mismatch（status=confirmed 且最新复测 inconclusive）", () => {
  const input = base({
    status: "confirmed",
    report: "漏洞已修复并复测完成。",
    retests: [{ id: 14, status: "completed", verdict: "inconclusive", finished_at: daysAgo(3) }],
  });
  const r = buildRecordClaimFinding(input, NOW).result!;
  assert.equal(r.verdict, "record_anchored_mismatch");
  const c = r.claims[0]!;
  assert.equal(c.verdict, "multi_field_mismatch");
  assert.deepEqual(c.mismatched_fields.sort(), ["retest_verdict", "status"]);
  assert.equal(r.multi_field_mismatch, 1);
});

test("报告级汇总：flagged 优先排序、输出上限截断、确定性且不修改输入", () => {
  const inputs: RecordClaimFindingInput[] = [];
  for (let i = 1; i <= 130; i++) {
    const flagged = i % 2 === 0;
    inputs.push(base({
      finding_id: i,
      report: "漏洞已修复。",
      retests: flagged
        ? [{ id: 1000 + i, status: "completed", verdict: "reproduced", finished_at: daysAgo(1) }]
        : [{ id: 1000 + i, status: "completed", verdict: "fixed", finished_at: daysAgo(1) }],
    }));
  }
  const snapshot = JSON.stringify(inputs);
  const report = buildRecordClaimAuditReport(inputs, NOW);
  assert.equal(JSON.stringify(inputs), snapshot);
  assert.equal(report.summary.findings_in_scope, 130);
  assert.equal(report.summary.eligible, 130);
  assert.equal(report.summary.findings_flagged, 65);
  assert.equal(report.summary.consistent, 65);
  assert.equal(report.summary.claims_total, 130);
  assert.equal(report.summary.one_field_mismatch, 65);
  assert.equal(report.summary.mismatched_field_counts.retest_verdict, 65);
  assert.equal(report.summary.returned, RECORD_CLAIM_OUTPUT_LIMIT);
  assert.equal(report.summary.truncated, true);
  assert.equal(report.findings.length, RECORD_CLAIM_OUTPUT_LIMIT);
  assert.equal(report.findings[0]!.finding_id, 2);
  assert.equal(report.findings[0]!.verdict, "record_anchored_mismatch");
  assert.equal(report.findings[65]!.verdict, "consistent");
  assert.equal(report.findings[65]!.finding_id, 1);
  assert.ok(report.recommendations.some((s) => s.includes("arXiv:2612.39883")));
  assert.ok(report.limits.some((s) => s.includes("只读")));

  const again = buildRecordClaimAuditReport(inputs, NOW);
  assert.deepEqual(report, again);

  const empty = buildRecordClaimAuditReport([], NOW);
  assert.equal(empty.summary.findings_in_scope, 0);
  assert.equal(empty.findings.length, 0);
  assert.equal(empty.recommendations.length, 1);
});
