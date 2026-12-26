import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildTaskAuditSummary,
  type TaskAuditFindingInput,
} from "../src/domains/findings/task-audit.ts";

const NOW = Date.parse("2026-12-27T00:00:00Z");
const at = (offsetMs: number) => new Date(NOW + offsetMs).toISOString();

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

const cleanSqli = (over: Partial<TaskAuditFindingInput> = {}): TaskAuditFindingInput => ({
  finding_id: 1,
  vulnclass: "SQL注入",
  name: "搜索接口报错注入",
  summary: "q 参数可触发数据库报错并泄露查询结构",
  evidence: "GET /api/search?q=1' -> HTTP/1.1 500 Internal Server Error，响应包含 SQL syntax error",
  severity: "high",
  status: "confirmed",
  verification_status: "verified",
  evidence_version: 3,
  created_at: at(-3_600_000),
  report: completeReport,
  report_status: "completed",
  report_quality: {},
  bindings: [{ binding_id: 1, role: "proof", snapshot_id: "snap-proof", captured_at: at(-3_000_000), created_at: at(-2_500_000), method: "GET", url: "/api/search?q=1'", status: 500, resp_hash: "resp-a" }],
  retests: [],
  verifications: [{ id: 5, state: "verified", evidence_version: 3, summary: "独立复核通过", proof_ids: ["snap-proof"], created_at: at(-2_400_000), finished_at: at(-2_300_000) }],
  ...over,
});

const weakSqli = (over: Partial<TaskAuditFindingInput> = {}): TaskAuditFindingInput =>
  cleanSqli({
    finding_id: 2,
    name: "搜索接口注入",
    summary: "存在注入",
    evidence: "已确认存在注入",
    verification_status: "not_reviewed",
    report: "",
    report_status: "basic",
    bindings: [],
    ...over,
  });

test("完整证据 + 独立复核 + 报告完整 + 错误签名预言机 → risk=clean、overall=clean", () => {
  const s = buildTaskAuditSummary([cleanSqli()], 100, NOW);
  assert.equal(s.scope.eligible, 1);
  assert.equal(s.overall_risk, "clean");
  assert.equal(s.summary.clean, 1);
  const f = s.findings[0]!;
  assert.deepEqual(f.flags, []);
  assert.equal(f.risk_score, 0);
  assert.equal(f.risk, "clean");
  assert.equal(f.maturity_level, 4);
  assert.equal(f.readiness_decision, "publish");
  assert.equal(f.authenticity_verdict, "intact");
  assert.equal(f.oracle_verdict, "oracle_confirmed");
  assert.ok(s.recommendations.some((r) => r.includes("通过本摘要包含的全部只读审计")));
  assert.ok(s.limits.length >= 3);
});

test("证据空洞 + 未复核 + 无报告 → high 风险，聚合多模块 flags 且排最前", () => {
  const s = buildTaskAuditSummary([cleanSqli({ finding_id: 10 }), weakSqli()], 100, NOW);
  assert.equal(s.overall_risk, "high");
  assert.equal(s.findings[0]!.finding_id, 2);
  const f = s.findings[0]!;
  assert.equal(f.risk, "high");
  assert.ok(f.risk_score >= 70);
  for (const flag of ["readiness_hold", "evidence_insufficient", "low_maturity", "oracle_missing"] as const) {
    assert.ok(f.flags.includes(flag), `应包含 flag ${flag}`);
  }
  assert.equal(s.summary.high, 1);
  assert.equal(s.summary.clean, 1);
  assert.equal(s.summary.by_flag.readiness_hold, 1);
  assert.ok(f.next_actions.length >= 2);
  assert.ok(s.next_actions.length >= 1);
  assert.ok(s.recommendations.some((r) => r.includes("高证据风险")));
  assert.ok(s.recommendations.some((r) => r.includes("非 LLM 预言机")));
  assert.equal(s.summary.risk_score_total, f.risk_score);
});

test("证据链时间线异常（绑定早于捕获）→ authenticity_review flag", () => {
  const s = buildTaskAuditSummary([
    cleanSqli({
      finding_id: 20,
      vulnclass: "IDOR",
      name: "订单详情越权访问",
      summary: "可越权读取他人订单详情",
      evidence: "GET /api/orders/1001 返回 200，响应包含他人订单详情数据",
      report: completeReport.replace(/SQL 注入/g, "越权访问"),
      verification_status: "verified",
      bindings: [
        { binding_id: 1, role: "baseline", snapshot_id: "snap-1", captured_at: NOW - 7_000_000, created_at: at(-7_500_000), url: "/api/orders/1000", method: "GET", status: 403, req_hash: "req-a", resp_hash: "resp-a" },
        { binding_id: 2, role: "proof", snapshot_id: "snap-2", captured_at: NOW - 3_000_000, created_at: at(-2_900_000), url: "/api/orders/1001", method: "GET", status: 200, req_hash: "req-b", resp_hash: "resp-b" },
      ],
    }),
  ], 100, NOW);
  const f = s.findings[0]!;
  assert.equal(f.authenticity_verdict, "review");
  assert.ok(f.flags.includes("authenticity_review"));
  assert.ok(f.next_actions.some((a) => a.includes("binding_before_capture")));
  assert.ok(s.recommendations.some((r) => r.includes("证据链时间线")));
});

test("修复声明与复测冲突（声称已修复但复测 reproduced）→ remediation_conflict + readiness_hold", () => {
  const s = buildTaskAuditSummary([
    cleanSqli({
      finding_id: 30,
      status: "fixed",
      report: "## 修复建议\n根因：已改为参数化查询并提交修复。\n## 复测方法\n复测通过。",
      report_quality: {},
      retests: [
        { status: "completed", verdict: "reproduced", summary: "再次复测仍可触发注入", evidence: "再次返回 SQL syntax error", agent_key: "retester", conversation_id: 9, finished_at: at(-600_000) },
      ],
    }),
  ], 100, NOW);
  const f = s.findings[0]!;
  assert.equal(f.remediation_verdict, "claim_conflict");
  assert.ok(f.flags.includes("remediation_conflict"));
  assert.ok(f.flags.includes("readiness_hold"));
  assert.equal(f.risk, "high");
  assert.ok(s.recommendations.some((r) => r.includes("修复声明")));
});

test("业务逻辑前提缺失 + 结论数字无依据 → business_logic_missing 与 claim_needs_qualification", () => {
  const s = buildTaskAuditSummary([
    {
      finding_id: 40,
      vulnclass: "业务逻辑漏洞-退款",
      name: "退款接口重复退款",
      summary: "退款接口可重复退款 5000 次，余额由 0 元变为 5000 元",
      evidence: "调用 /api/refund 返回 200，退款成功",
      severity: "high",
      status: "confirmed",
      verification_status: "verified",
      report: "",
      report_quality: {},
      bindings: [],
      retests: [],
      verifications: [],
    },
  ], 100, NOW);
  const f = s.findings[0]!;
  assert.ok(f.flags.includes("business_logic_missing"));
  assert.ok(f.flags.includes("claim_needs_qualification"));
  assert.ok(f.next_actions.some((a) => a.includes("干净") || a.includes("初始状态")));
  assert.ok(s.recommendations.some((r) => r.includes("业务逻辑发现缺少状态前提")));
  assert.ok(s.recommendations.some((r) => r.includes("数字/范围/执行声明缺证据支撑")));
});

test("排除 pending/false_positive/duplicate/ignored，去重 id，忽略非法 id；空输入给出提示", () => {
  const s = buildTaskAuditSummary([
    cleanSqli({ finding_id: 50 }),
    cleanSqli({ finding_id: 50 }),
    weakSqli({ finding_id: 51, status: "pending" }),
    cleanSqli({ finding_id: 52, status: "false_positive" }),
    cleanSqli({ finding_id: 53, status: "duplicate" }),
    cleanSqli({ finding_id: 54, status: "ignored" }),
    cleanSqli({ finding_id: 0 }),
  ], 100, NOW);
  assert.equal(s.scope.findings_in_scope, 6);
  assert.equal(s.scope.eligible, 1);
  assert.equal(s.scope.excluded, 4);
  assert.deepEqual(s.excluded.map((e) => e.status), ["pending", "false_positive", "duplicate", "ignored"]);
  const empty = buildTaskAuditSummary([], 100, NOW);
  assert.equal(empty.overall_risk, "clean");
  assert.ok(empty.recommendations.some((r) => r.includes("没有进入任务级证据审计摘要")));
  assert.ok(empty.limits.length >= 3);
});

test("排序：风险分降序 → 严重度降序 → finding_id 升序；limit 截断生效", () => {
  const s = buildTaskAuditSummary([
    weakSqli({ finding_id: 63, severity: "low" }),
    weakSqli({ finding_id: 62, severity: "critical" }),
    cleanSqli({ finding_id: 61 }),
    weakSqli({ finding_id: 64, severity: "critical" }),
  ], 2, NOW);
  assert.equal(s.summary.returned, 2);
  assert.equal(s.summary.truncated, true);
  assert.equal(s.findings[0]!.severity, "critical");
  assert.equal(s.findings[0]!.finding_id, 62);
  assert.equal(s.findings[1]!.finding_id, 64);
  const full = buildTaskAuditSummary([
    weakSqli({ finding_id: 63, severity: "low" }),
    weakSqli({ finding_id: 62, severity: "critical" }),
    cleanSqli({ finding_id: 61 }),
    weakSqli({ finding_id: 64, severity: "critical" }),
  ], 100, NOW);
  assert.deepEqual(full.findings.map((f) => f.finding_id), [62, 64, 63, 61]);
});
