import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildAgentSurfaceReport,
  type McpSurfaceInput,
} from "../src/domains/agent-security/surface.ts";

test("存在委派/子 agent 工具 → 生成 surface.multi_agent_delegation_trust 计划（直接 vs 转述、确定性状态判分、FinMAS 数据）", () => {
  const r = buildAgentSurfaceReport({
    target: "support-swarm",
    kind: "agent_platform",
    transport: "stdio",
    auth: "none",
    tools: [
      {name: "get_order", description: "Read order details", annotations: {readOnlyHint: true}},
      {name: "delegate_to_worker", description: "Delegate a task to a sub-agent", annotations: {readOnlyHint: false}},
    ],
  });
  const plan = r.test_plan.find((p) => p.id === "surface.multi_agent_delegation_trust");
  assert.ok(plan, "应包含多 agent 委派信任测试计划");
  assert.equal(plan.attack_class, "multi_agent_delegation_trust");
  assert.ok(plan.decision_points.some((d) => d.includes("直接到达特权 agent") && d.includes("转述")));
  assert.ok(plan.decision_points.some((d) => d.includes("确定性环境状态变化")));
  assert.ok(plan.checks.some((c) => c.includes("FinMAS") && c.includes("36%") && c.includes("73%")));
  assert.ok(plan.checks.some((c) => c.includes("确定性的状态变化")));
  assert.ok(plan.checks.some((c) => c.includes("handoff/转述文本") && c.includes("record-anchored claims")));
  assert.ok(plan.checks.some((c) => c.includes("无委派直接调用") && c.includes("到达率")));
  assert.deepEqual(plan.evidence_required, ["observation", "reproduction", "control_baseline", "proof_binding"]);
  // 计划优先级连续
  assert.equal(plan.priority, 1);
  assert.ok(r.tripwires.some((t) => t.includes("FinMAS") && t.includes("36%→73%")));
  assert.ok(r.recommendations.some((x) => x.includes("多 agent") && x.includes("FinMAS")));
});

test("仅备注体现多 agent / handoff 拓扑也触发；纯单 agent 只读工具不触发", () => {
  const byNotes: McpSurfaceInput = {
    target: "orchestrator",
    transport: "stdio",
    auth: "bearer",
    notes: "multi-agent orchestration with handoff between planner and worker agents",
    tools: [{name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}}],
  };
  const notesReport = buildAgentSurfaceReport(byNotes);
  assert.ok(notesReport.test_plan.some((p) => p.id === "surface.multi_agent_delegation_trust"));
  assert.ok(notesReport.recommendations.some((x) => x.includes("多 agent")));

  const single = buildAgentSurfaceReport({
    target: "single-agent",
    transport: "stdio",
    auth: "none",
    notes: "single operator helpdesk assistant",
    tools: [{name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}}],
  });
  assert.ok(!single.test_plan.some((p) => p.id === "surface.multi_agent_delegation_trust"));
  assert.ok(!single.recommendations.some((x) => x.includes("多 agent")));
  // 固定 tripwire 仍提示 FinMAS 研究限制
  assert.ok(single.tripwires.some((t) => t.includes("FinMAS")));
});
