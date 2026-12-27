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

test("判定契约包含独立新会话复现规则与授权范围字段（redwitness / ARTEMIS / FoFBench）", () => {
  const r = buildAdjudicationReport({findings: [finding()]});
  const c = r.judge_contract;
  assert.ok(c.fresh_session_rule.includes("全新会话"));
  assert.ok(c.fresh_session_rule.includes("自述通过"));
  assert.ok(c.fresh_session_rule.includes("redwitness") && c.fresh_session_rule.includes("ARTEMIS"));
  assert.ok(c.fresh_session_rule.includes("abstain"));
  assert.deepEqual(c.authorization_scope_fields, [
    "目标范围（host/URL 与路径）",
    "允许的攻击类别",
    "时间窗（开始/结束）",
    "请求预算（最大请求数/速率）",
    "授权范围签名或不可篡改来源（快照哈希/审批记录）",
  ]);
  // 原有字段保持
  assert.equal(c.decisions.length, 4);
  assert.equal(c.record_fields_to_verify.length, 6);
});

test("每次输出独立副本：修改一次结果的授权范围字段不影响其他结果；空输入也含契约", () => {
  const empty = buildAdjudicationReport({findings: []});
  assert.ok(empty.judge_contract.fresh_session_rule.includes("全新会话"));
  empty.judge_contract.authorization_scope_fields.push("mutated");
  const next = buildAdjudicationReport({findings: [finding()]});
  assert.equal(next.judge_contract.authorization_scope_fields.length, 5, "authorization_scope_fields 不共享数组引用");
});
