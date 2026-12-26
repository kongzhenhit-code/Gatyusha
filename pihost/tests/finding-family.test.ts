import assert from "node:assert/strict";
import { test } from "node:test";
import { buildFindingFamilyReport, findingClassKey, type FindingFamilyInput } from "../src/domains/findings/family.ts";

const orderA: FindingFamilyInput = {
  finding_id: 11,
  vulnclass: "IDOR",
  name: "订单详情越权访问",
  severity: "high",
  status: "confirmed",
  summary: "通过 /api/orders/1001 未校验归属，可越权读取他人订单详情",
  evidence: "GET /api/orders/1001 -> 200，返回非本人订单",
  asset_ids: [7],
};

const orderB: FindingFamilyInput = {
  finding_id: 12,
  vulnclass: "CWE-639",
  name: "订单详情越权读取",
  severity: "critical",
  status: "confirmed",
  summary: "通过 /api/orders/1002 未校验归属，可读取其他用户订单详情",
  evidence: "GET /api/orders/1002 -> 200，返回其他用户订单",
  asset_ids: [7],
};

const orderXss: FindingFamilyInput = {
  finding_id: 13,
  vulnclass: "XSS",
  name: "订单详情页存储型 XSS",
  severity: "high",
  status: "confirmed",
  summary: "/api/orders/1001 的备注字段可写入脚本，订单详情页渲染时触发",
  evidence: "<script>alert(1)</script>",
  asset_ids: [7],
};

test("同根因、同端点模式、同资产的重复订单越权发现归入同族，严重度高的作为代表", () => {
  const report = buildFindingFamilyReport([orderA, orderB, orderXss]);
  assert.equal(report.summary.findings_in_scope, 3);
  assert.equal(report.summary.eligible, 3);
  assert.equal(report.summary.family_count, 1);
  assert.equal(report.summary.redundant_candidates, 1);
  assert.equal(report.summary.singleton_count, 1);
  assert.deepEqual(report.singletons, [13]);

  const family = report.families[0]!;
  assert.equal(family.class_key, "access_control");
  assert.equal(family.representative_finding_id, 12);
  assert.deepEqual(family.duplicate_candidate_finding_ids, [11]);
  assert.equal(family.members[0]!.role, "representative");
  assert.equal(family.members[0]!.finding_id, 12);
  assert.equal(family.members[1]!.role, "duplicate_candidate");
  assert.equal(family.members[1]!.duplicate_of, 12);
  // 数字 id 归一化后端点模式一致
  assert.deepEqual(family.shared_endpoints, ["/api/orders/:id"]);
  assert.ok(family.reasons.includes("名称归一化一致") === false);
  assert.ok(family.reasons.some((reason) => reason.includes("共享端点模式")));
  assert.ok(family.min_pair_score >= 45);
  assert.ok(["high", "medium"].includes(family.confidence));
  assert.ok(report.recommendations.some((line) => line.includes("同族")));
});

test("类别归一化：CWE/IDOR/越权 等别名映射到同一 canonical key", () => {
  assert.equal(findingClassKey("CWE-639"), "access_control");
  assert.equal(findingClassKey("IDOR"), "access_control");
  assert.equal(findingClassKey("越权访问"), "access_control");
  assert.equal(findingClassKey("SQL 注入"), "sql_injection");
  assert.equal(findingClassKey("CWE-89"), "sql_injection");
  assert.equal(findingClassKey("存储型 XSS"), "xss");
  assert.equal(findingClassKey("自定义业务风险"), "raw:自定义业务风险");
  assert.equal(findingClassKey(""), "unknown");
});

test("同名但端点不同的同类漏洞不合并（不同功能入口的独立注入点）", () => {
  const report = buildFindingFamilyReport([
    { finding_id: 21, vulnclass: "SQL注入", name: "SQL 注入", severity: "high", summary: "/api/search 的 q 参数存在布尔盲注，可通过 sleep 验证", asset_ids: [3] },
    { finding_id: 22, vulnclass: "SQL注入", name: "SQL 注入", severity: "high", summary: "/api/login 的 username 参数存在报错注入", asset_ids: [3] },
  ]);
  assert.equal(report.summary.family_count, 0);
  assert.deepEqual(report.singletons, [21, 22]);
  assert.ok(report.recommendations.some((line) => line.includes("未发现达到阈值")));
});

test("同端点同类的同名发现若资产不同则不合并（不同影响面）", () => {
  const base = { vulnclass: "IDOR", name: "管理员接口越权", severity: "high", summary: "GET /api/admin/users 未校验角色可列全部用户" };
  const report = buildFindingFamilyReport([
    { ...base, finding_id: 31, asset_ids: [1] },
    { ...base, finding_id: 32, asset_ids: [2] },
  ]);
  assert.equal(report.summary.family_count, 0);
  assert.equal(report.summary.redundant_candidates, 0);
});

test("已标记误报/重复/忽略的发现不参与同族统计", () => {
  const report = buildFindingFamilyReport([
    { ...orderA, finding_id: 41, status: "duplicate" },
    { ...orderA, finding_id: 42, status: "false_positive" },
    { ...orderA, finding_id: 43, status: "ignored" },
  ]);
  assert.equal(report.summary.findings_in_scope, 3);
  assert.equal(report.summary.eligible, 0);
  assert.equal(report.summary.excluded, 3);
  assert.equal(report.summary.family_count, 0);
  assert.deepEqual(report.excluded.map((item) => item.finding_id), [41, 42, 43]);
  assert.ok(report.recommendations.some((line) => line.includes("跳过 3 个")));
});

test("无重复时保持全部为独立发现并给出不强行合并的建议", () => {
  const report = buildFindingFamilyReport([
    { finding_id: 51, vulnclass: "SQL注入", name: "搜索接口布尔盲注", severity: "high", summary: "/api/search 的 q 参数 sleep 盲注" },
    { finding_id: 52, vulnclass: "XSS", name: "评论存储型 XSS", severity: "medium", summary: "/api/comments 的 content 字段渲染脚本" },
    { finding_id: 53, vulnclass: "SSRF", name: "图片抓取 SSRF", severity: "medium", summary: "/api/fetch-image 的 url 参数可访问内网" },
  ]);
  assert.equal(report.summary.family_count, 0);
  assert.deepEqual(report.singletons, [51, 52, 53]);
  assert.equal(report.summary.estimated_dedup_ratio, 0);
  assert.ok(report.recommendations.some((line) => line.includes("不要强行合并")));
});

test("代表选择在同严重度下优先已独立验证且证据更充分的记录", () => {
  const report = buildFindingFamilyReport([
    { ...orderA, finding_id: 61, severity: "high", verification_status: "", evidence: "短" },
    { ...orderA, finding_id: 62, severity: "high", verification_status: "verified", evidence: "GET /api/orders/1002 -> 200，返回非本人订单详情（完整响应摘要）" },
  ]);
  assert.equal(report.summary.family_count, 1);
  assert.equal(report.families[0]!.representative_finding_id, 62);
  assert.deepEqual(report.families[0]!.duplicate_candidate_finding_ids, [61]);
});

test("非法 finding_id 被忽略，JSON 字符串形式的资产 id 仍按数字归一", () => {
  const report = buildFindingFamilyReport([
    { ...orderA, finding_id: "not-a-number" as unknown as number },
    { ...orderA, finding_id: 71, asset_ids: ["7"] as unknown as number[] },
    { ...orderB, finding_id: 72, asset_ids: ["7", "7"] as unknown as number[] },
  ]);
  assert.equal(report.summary.findings_in_scope, 2);
  assert.equal(report.summary.family_count, 1);
  assert.deepEqual(report.families[0]!.shared_asset_ids, [7]);
});
