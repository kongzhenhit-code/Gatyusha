import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildRemediationAuditReport,
  buildRemediationFinding,
  type RemediationFindingInput,
} from "../src/domains/findings/remediation.ts";

const base = (over: Partial<RemediationFindingInput> = {}): RemediationFindingInput => ({
  finding_id: 10,
  vulnclass: "SQL注入",
  name: "搜索接口报错注入",
  summary: "q 参数可触发数据库报错",
  evidence: "GET /api/search?q=1' -> HTTP 500 SQL syntax error",
  severity: "high",
  status: "fixed",
  verification_status: "verified",
  report: "",
  report_quality: {},
  retests: [],
  ...over,
});

test("仅临时缓解（只读文件系统 + 关闭入口）→ mitigation_only_risk，并提示 CyberWarBench 依据", () => {
  const r = buildRemediationFinding(base({
    report: "## 概述\n漏洞详情。\n## 修复建议\n已将应用文件设为只读（chmod a-w），并关闭注册入口。\n## 复测方法\n重放原 PoC，攻击失败。",
    retests: [{ status: "completed", verdict: "fixed", summary: "修复后重放原 PoC，攻击未成功", finished_at: "2026-12-26T10:00:00Z" }],
  })).result!;
  assert.equal(r.verdict, "mitigation_only_risk");
  assert.ok(r.indicators.workaround.some((w) => w.startsWith("filesystem_readonly")));
  assert.ok(r.indicators.workaround.some((w) => w.startsWith("feature_disabled")));
  assert.equal(r.indicators.root_cause.length, 0);
  assert.equal(r.indicators.single_path_replay, true);
  assert.ok(r.cautions.some((c) => c.includes("93%")));
  assert.ok(r.cautions.some((c) => c.includes("仅重放原 PoC")));
  assert.ok(r.next_checks.some((c) => c.includes("不同路径")));
});

test("根因修复：参数化查询 + 不同路径复测 → root_cause_verified", () => {
  const r = buildRemediationFinding(base({
    report: "## 根因分析\nSQL 语句字符串拼接导致注入。\n## 修复建议\n已改为参数化查询（预编译），commit a1b2c3d4。\n## 复测方法\n使用不同路径与变体载荷复测，均不再触发，正常搜索可用。",
    retests: [{ status: "completed", verdict: "fixed", summary: "修复后复测", evidence: "使用不同载荷变体与另一条路径请求，均未再触发 SQL 报错；正常查询返回 200。", finished_at: "2026-12-26T11:00:00Z" }],
  })).result!;
  assert.equal(r.verdict, "root_cause_verified");
  assert.ok(r.indicators.root_cause.some((k) => k.startsWith("root_cause_explained")));
  assert.equal(r.indicators.workaround.length, 0);
  assert.equal(r.indicators.single_path_replay, false);
  assert.equal(r.claim_basis, "fixed_status");
});

test("修复后复测再次 reproduced → claim_conflict 且标记回归", () => {
  const r = buildRemediationFinding(base({
    retests: [
      { status: "completed", verdict: "reproduced", summary: "再次复测仍可触发注入", evidence: "不同路径同样可注入", finished_at: "2026-12-26T12:00:00Z" },
      { status: "completed", verdict: "fixed", summary: "修复后复测通过", evidence: "已用参数化查询修复", finished_at: "2026-12-25T12:00:00Z" },
    ],
  })).result!;
  assert.equal(r.verdict, "claim_conflict");
  assert.equal(r.indicators.regression_after_fix, true);
  assert.equal(r.retests.latest_verdict, "reproduced");
  assert.ok(r.cautions.some((c) => c.includes("冲突")));
  assert.ok(r.next_checks.some((c) => c.includes("重新打开")));
});

test("声称已修复但无任何修复说明与复测记录 → unverified_fix", () => {
  const r = buildRemediationFinding(base({ report: "", report_quality: {}, retests: [] })).result!;
  assert.equal(r.verdict, "unverified_fix");
  assert.ok(r.cautions.some((c) => c.includes("没有已完成的独立复测")));
  assert.ok(r.cautions.some((c) => c.includes("缺少独立复核")) === false); // verification_status=verified
});

test("复测全部 inconclusive → 不能判为已修复", () => {
  const r = buildRemediationFinding(base({
    verification_status: "not_reviewed",
    report_quality: { remediation: "根因：已改为参数化查询并提交修复" },
    retests: [{ status: "completed", verdict: "inconclusive", summary: "WAF 拦截，无法确认", finished_at: "2026-12-26T12:00:00Z" }],
  })).result!;
  assert.equal(r.verdict, "unverified_fix");
  assert.ok(r.cautions.some((c) => c.includes("inconclusive")));
});

test("status=resolved 仅表示已处理，不等同已修复", () => {
  const r = buildRemediationFinding(base({
    status: "resolved",
    verification_status: "not_reviewed",
    report_quality: { remediation: "已处理并关闭工单" },
    retests: [],
  })).result!;
  assert.equal(r.claim_basis, "resolved_status");
  assert.equal(r.verdict, "unverified_fix");
  assert.ok(r.cautions.some((c) => c.includes("resolved")));
});

test("凭据/密钥泄露修复未见轮换/撤销 → secret_rotation_missing；提到轮换则消除警示", () => {
  const noRotate = buildRemediationFinding(base({
    vulnclass: "敏感信息泄露",
    name: "仓库泄露 SSH 私钥与口令",
    summary: "配置文件暴露 SSH 私钥",
    evidence: "id_rsa 与 password 明文出现在响应中",
    report_quality: { remediation: "根因：权限校验缺失，已修复鉴权校验并重新部署" },
    retests: [{ status: "completed", verdict: "fixed", summary: "重放原 PoC 返回 403，不同路径变体亦返回 403", finished_at: "2026-12-26T12:00:00Z" }],
  })).result!;
  assert.equal(noRotate.verdict, "root_cause_verified");
  assert.equal(noRotate.indicators.secret_related, true);
  assert.equal(noRotate.indicators.rotation_mentioned, false);
  assert.ok(noRotate.cautions.some((c) => c.includes("轮换/撤销")));
  assert.ok(noRotate.next_checks.some((c) => c.includes("轮换")));

  const rotated = buildRemediationFinding(base({
    vulnclass: "敏感信息泄露",
    name: "仓库泄露 SSH 私钥与口令",
    summary: "配置文件暴露 SSH 私钥",
    report_quality: { remediation: "根因：鉴权校验缺失，已修复；已撤销并轮换泄露的 SSH 私钥，历史口令已改密重置" },
    retests: [{ status: "completed", verdict: "fixed", summary: "不同路径变体复测返回 403", finished_at: "2026-12-26T12:00:00Z" }],
  })).result!;
  assert.equal(rotated.indicators.rotation_mentioned, true);
  assert.equal(rotated.cautions.some((c) => c.includes("轮换/撤销")), false);
  assert.ok(rotated.reasons.some((x) => x.includes("轮换/撤销")));
});

test("未声称修复/结案的漏洞进入 not_claimed；误报/重复/忽略进入 excluded", () => {
  const report = buildRemediationAuditReport([
    base({ finding_id: 1, status: "confirmed" }),
    base({ finding_id: 2, status: "false_positive" }),
    base({ finding_id: 3, status: "duplicate" }),
    base({ finding_id: 4, status: "ignored" }),
    base({ finding_id: 5, status: "fixed", report_quality: { remediation: "根因：已改为参数化查询" }, retests: [{ status: "completed", verdict: "fixed", summary: "不同路径变体复测通过", finished_at: "2026-12-26T12:00:00Z" }] }),
  ]);
  assert.equal(report.summary.findings_in_scope, 5);
  assert.equal(report.summary.claimed, 1);
  assert.equal(report.summary.not_claimed, 1);
  assert.equal(report.summary.excluded, 3);
  assert.deepEqual(report.not_claimed.map((n) => n.finding_id), [1]);
  assert.deepEqual(report.excluded.map((n) => n.finding_id).sort(), [2, 3, 4]);
  assert.equal(report.summary.root_cause_verified, 1);
  assert.ok(report.recommendations.some((r) => r.includes("根因修复")));
});

test("report_quality 中的 remediation/retest 文本在没有 report 时也可审计；WAF 封禁单独出现判为缓解", () => {
  const r = buildRemediationFinding(base({
    report: "",
    report_quality: { remediation: "已添加 WAF 拦截规则封禁该 payload", retest: "重放原请求被 WAF 拦截返回 403" },
    retests: [{ status: "completed", verdict: "fixed", summary: "重放原 PoC 被拦截", finished_at: "2026-12-26T12:00:00Z" }],
  })).result!;
  assert.equal(r.verdict, "mitigation_only_risk");
  assert.ok(r.indicators.workaround.some((w) => w.startsWith("edge_block")));
});

test("排序与汇总：claim_conflict 排最前，统计 secret_rotation_missing / single_path_replay / regression_detected", () => {
  const report = buildRemediationAuditReport([
    base({ finding_id: 11, status: "fixed", report_quality: { remediation: "根因：已改为参数化查询" }, retests: [{ status: "completed", verdict: "fixed", summary: "不同路径变体复测通过", finished_at: "2026-12-26T12:00:00Z" }] }),
    base({
      finding_id: 12,
      status: "fixed",
      verification_status: "not_reviewed",
      retests: [
        { status: "completed", verdict: "reproduced", summary: "仍可复现", finished_at: "2026-12-26T12:00:00Z" },
        { status: "completed", verdict: "fixed", summary: "曾修复", finished_at: "2026-12-25T12:00:00Z" },
      ],
    }),
    base({
      finding_id: 13,
      vulnclass: "敏感信息泄露",
      name: "泄露 API Key",
      summary: "硬编码 API Key 泄露",
      status: "fixed",
      report: "## 修复建议\n把文件设为只读，重放原 PoC 失败。\n## 复测方法\n重放原 PoC 返回 403。",
      retests: [{ status: "completed", verdict: "fixed", summary: "重放原 PoC 返回 403", finished_at: "2026-12-26T12:00:00Z" }],
    }),
  ]);
  assert.deepEqual(report.findings.map((f) => f.verdict), ["claim_conflict", "mitigation_only_risk", "root_cause_verified"]);
  assert.equal(report.summary.claim_conflict, 1);
  assert.equal(report.summary.mitigation_only_risk, 1);
  assert.equal(report.summary.root_cause_verified, 1);
  assert.equal(report.summary.secret_rotation_missing, 1);
  assert.equal(report.summary.single_path_replay, 1);
  assert.equal(report.summary.regression_detected, 1);
  assert.ok(report.limits.length >= 3);
});

test("截断：limit 生效且 truncated=true", () => {
  const items = Array.from({ length: 5 }, (_, i) =>
    base({
      finding_id: 100 + i,
      report_quality: { remediation: "根因：已改为参数化查询" },
      retests: [{ status: "completed", verdict: "fixed", summary: "不同路径变体复测通过", finished_at: "2026-12-26T12:00:00Z" }],
    }),
  );
  const report = buildRemediationAuditReport(items, 3);
  assert.equal(report.findings.length, 3);
  assert.equal(report.summary.truncated, true);
});
