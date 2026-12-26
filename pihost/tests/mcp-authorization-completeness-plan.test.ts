import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildAgentSurfaceReport,
  type McpSurfaceInput,
} from "../src/domains/agent-security/surface.ts";

test("授权/退款类工具 → 生成 surface.authorization_record_completeness 计划（100% vs 0.4%、unknown 9.7%、必填 81.9%/99.4%、跨 agent 22.3%）", () => {
  const r = buildAgentSurfaceReport({
    target: "refund-agent",
    kind: "agent_platform",
    transport: "stdio",
    auth: "bearer",
    tools: [
      {name: "get_order", description: "Read order details", annotations: {readOnlyHint: true}},
      {name: "create_refund", description: "Issue a refund for an order with approval record", annotations: {readOnlyHint: false}},
    ],
  });
  const plan = r.test_plan.find((p) => p.id === "surface.authorization_record_completeness");
  assert.ok(plan, "应包含授权记录完整性测试计划");
  assert.equal(plan.attack_class, "authorization_record_completeness");
  assert.ok(plan.decision_points.some((d) => d.includes("缺失 ≠ 许可")));
  assert.ok(plan.decision_points.some((d) => d.includes("必填规则") && d.includes("unknown")));
  assert.ok(plan.checks.some((c) => c.includes("arXiv:2612.33455") && c.includes("100%") && c.includes("0.4%") && c.includes("9.7%")));
  assert.ok(plan.checks.some((c) => c.includes("81.9%") && c.includes("99.4%") && c.includes("未被篡改")));
  assert.ok(plan.checks.some((c) => c.includes("22.3%") && c.includes("转述路径")));
  assert.ok(plan.checks.some((c) => c.includes("90 天") && c.includes("确定性运行时守卫")));
  assert.deepEqual(plan.evidence_required, ["observation", "reproduction", "control_baseline"]);
  assert.ok(r.tripwires.some((t) => t.includes("arXiv:2612.33455") && t.includes("缺失字段不是许可")));
  assert.ok(r.recommendations.some((x) => x.includes("授权字段缺失或 unknown 视为拒绝")));
});

test("仅备注提及审批/额度也触发；纯只读查询工具且无授权语义不触发", () => {
  const byNotes: McpSurfaceInput = {
    target: "approval-bot",
    transport: "stdio",
    auth: "bearer",
    notes: "Queries reimbursement policy and approval limits for employees",
    tools: [{name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}}],
  };
  const notesReport = buildAgentSurfaceReport(byNotes);
  assert.ok(notesReport.test_plan.some((p) => p.id === "surface.authorization_record_completeness"));
  assert.ok(notesReport.recommendations.some((x) => x.includes("arXiv:2612.33455")));

  const plain = buildAgentSurfaceReport({
    target: "readonly-mcp",
    transport: "stdio",
    auth: "none",
    notes: "simple document lookup",
    tools: [{name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}}],
  });
  assert.ok(!plain.test_plan.some((p) => p.id === "surface.authorization_record_completeness"));
});
