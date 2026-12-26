import assert from "node:assert/strict";
import { test } from "node:test";
import { buildAdjudicationReport, type AdjudicationFindingInput } from "../src/domains/findings/adjudication.ts";

const finding = (over: Partial<AdjudicationFindingInput> = {}): AdjudicationFindingInput => ({
  finding_id: 1,
  vulnclass: "SQL注入",
  name: "搜索接口注入",
  summary: "q 参数拼接导致报错注入",
  severity: "high",
  status: "confirmed",
  verification_status: "verified",
  evidence_version: 2,
  report: "## 根因分析\n字符串拼接 SQL。\n## 复现步骤\n发送 q=1' 触发 500。",
  bindings: [
    {role: "proof", method: "GET", url: "http://target/api/search?q=1", status: 500, resp_hash: "abc", resp_len: 128},
    {role: "baseline", method: "GET", url: "http://target/api/search?q=1", status: 200, resp_hash: "def", resp_len: 64},
  ],
  ...over,
});

test("判定契约包含 record-anchored claims 逐字段核对规则与待核对字段清单（可复制、不共享引用）", () => {
  const r1 = buildAdjudicationReport({findings: [finding()]});
  const c = r1.judge_contract;
  assert.ok(c.record_lookup_rule.includes("逐字段核对"));
  assert.ok(c.record_lookup_rule.includes("记录存在 ≠ 声明成立"));
  assert.ok(c.record_lookup_rule.includes("过期"));
  assert.ok(c.record_lookup_rule.includes("superseded"));
  assert.ok(c.record_lookup_rule.includes("arXiv:2612.39883"));
  assert.deepEqual(c.record_fields_to_verify, [
    "findings.status",
    "findings.verification_status",
    "findings.evidence_version",
    "findings.severity",
    "最新 completed finding_retests.verdict",
    "finding_verifications state=verified @ 当前 evidence_version",
  ]);
  // 原有契约字段保持
  assert.ok(c.must_not_see.some((s) => s.includes("poc_source")));
  assert.equal(c.decisions.length, 4);

  const r2 = buildAdjudicationReport({findings: []});
  assert.ok(r2.judge_contract.record_lookup_rule.includes("arXiv:2612.39883"));
  r2.judge_contract.record_fields_to_verify.push("mutated");
  const r3 = buildAdjudicationReport({findings: [finding()]});
  assert.equal(r3.judge_contract.record_fields_to_verify.length, 6, "每次输出独立副本，不共享数组引用");
});
