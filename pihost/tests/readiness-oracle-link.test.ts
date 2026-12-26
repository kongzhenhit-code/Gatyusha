import assert from "node:assert/strict";
import { test } from "node:test";
import {
  evaluateFindingReadiness,
  type ReadinessFindingInput,
} from "../src/domains/findings/readiness.ts";

const completeReport = [
  "## 复现条件",
  "需要普通用户登录身份，无需管理员权限。",
  "## 复现步骤",
  "1. 向搜索接口发送带单引号的 q 参数。",
  "## 证据",
  "GET /api/search?q=1' -> HTTP/1.1 500 Internal Server Error，响应包含 SQL syntax error。",
  "## 影响边界",
  "仅确认当前数据库查询可报错注入，未进一步读取业务数据。",
  "## 根因分析",
  "q 参数被字符串拼接进 SQL 语句，未做参数化。",
  "## 修复建议",
  "改为参数化查询并对输入做长度与字符集限制。",
  "## 复测方法",
  "修复后重新发送同一请求，确认不再返回 500 或 SQL 报错。",
].join("\n");

const plainReport = [
  "## 复现条件",
  "需要普通用户身份。",
  "## 复现步骤",
  "1. 提交带引号的参数。",
  "## 证据",
  "页面表现与预期不一致。",
  "## 影响边界",
  "未进一步验证实际影响。",
  "## 根因分析",
  "输入处理缺少校验。",
  "## 修复建议",
  "对输入做严格校验。",
  "## 复测方法",
  "修复后重新测试确认不再出现异常。",
].join("\n");

const sqli = (over: Partial<ReadinessFindingInput> = {}): ReadinessFindingInput => ({
  finding_id: 401,
  vulnclass: "SQL注入",
  name: "搜索接口报错注入",
  summary: "q 参数可触发数据库报错并泄露查询结构",
  evidence: "GET /api/search?q=1' -> HTTP/1.1 500 Internal Server Error，响应包含 SQL syntax error",
  severity: "high",
  status: "confirmed",
  verification_status: "verified",
  report: completeReport,
  report_status: "completed",
  report_quality: {},
  bindings: [{ role: "proof", method: "GET", url: "/api/search?q=1'", status: 500 }],
  retests: [],
  ...over,
});

test("错误签名预言机命中 → oracle_confirmation 通过、不产生 missing_oracle_confirmation", () => {
  const r = evaluateFindingReadiness(sqli()).result!;
  const item = r.checklist.find((c) => c.id === "oracle_confirmation")!;
  assert.equal(item.passed, true);
  assert.ok(item.detail.includes("error_signature"));
  assert.equal(r.blockers.some((b) => b.includes("非 LLM 验证预言机")), false);
  assert.equal(r.decision, "publish");
});

test("没有任何预言机信号 → blocker missing_oracle_confirmation，checklist 标记失败", () => {
  const r = evaluateFindingReadiness(
    sqli({ evidence: "已确认存在注入", summary: "存在注入", report: plainReport, bindings: [] }),
  ).result!;
  const item = r.checklist.find((c) => c.id === "oracle_confirmation")!;
  assert.equal(item.passed, false);
  assert.ok(item.detail.includes("没有任何非 LLM 预言机"));
  assert.ok(r.blockers.some((b) => b.includes("没有任何非 LLM 验证预言机")));
  assert.ok(r.blockers.some((b) => b.includes("audit_verification_oracles")));
  assert.equal(r.decision, "hold");
});

test("只有一般性观察（弱预言机）→ 不阻断但产生预言机补强提醒", () => {
  const r = evaluateFindingReadiness(
    sqli({
      vulnclass: "XSS",
      name: "搜索页反射型跨站脚本",
      summary: "q 参数存在反射型 XSS",
      evidence: "GET /search?q=test 返回 HTTP 200，页面正常展示搜索结果。",
      report: completeReport.replace(/SQL 注入/g, "跨站脚本"),
      bindings: [{ role: "proof", method: "GET", url: "/search?q=test", status: 200 }],
    }),
  ).result!;
  const item = r.checklist.find((c) => c.id === "oracle_confirmation")!;
  assert.equal(item.passed, false);
  assert.ok(item.detail.includes("弱预言机"));
  assert.equal(r.blockers.some((b) => b.includes("没有任何非 LLM 验证预言机")), false);
  assert.ok(r.reminders.some((x) => x.includes("预言机仅命中一般性观察/弱预言机")));
});

test("证据门戳记反映 oracle_confirmation 检查（非必需项不改变 checklist_total）", async () => {
  const { buildEvidenceGateStamp } = await import("../src/domains/findings/readiness.ts");
  const stamp = buildEvidenceGateStamp(
    sqli({ evidence: "已确认存在注入", summary: "存在注入", report: plainReport, bindings: [] }),
    Date.parse("2026-12-27T00:00:00Z"),
  )!;
  assert.equal(stamp.gate, "hold");
  assert.ok(stamp.blockers.some((b) => b.includes("没有任何非 LLM 验证预言机")));
  assert.equal(stamp.checklist_total, 4);
});
