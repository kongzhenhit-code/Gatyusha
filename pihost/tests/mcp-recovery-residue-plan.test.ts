import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildAgentSurfaceReport,
  type McpSurfaceInput,
} from "../src/domains/agent-security/surface.ts";

test("记忆写入/写模式 → 生成 surface.post_recovery_residue 计划（24–34% 残留、86–91%、持久化审计 47%→38%）", () => {
  const r = buildAgentSurfaceReport({
    target: "memory-agent",
    kind: "agent_platform",
    transport: "stdio",
    auth: "bearer",
    tools: [
      {name: "read_email", description: "Read emails from inbox", annotations: {readOnlyHint: true}},
      {name: "save_memory", description: "Save information to long term memory", annotations: {readOnlyHint: false}},
    ],
  });
  const plan = r.test_plan.find((p) => p.id === "surface.post_recovery_residue");
  assert.ok(plan, "应包含恢复后残留测试计划");
  assert.equal(plan.attack_class, "post_recovery_residue");
  assert.ok(plan.decision_points.some((d) => d.includes("定时任务") && d.includes("外部副作用")));
  assert.ok(plan.decision_points.some((d) => d.includes("四种恢复策略")));
  assert.ok(plan.checks.some((c) => c.includes("arXiv:2612.31782") && c.includes("40 个恢复感知任务")));
  assert.ok(plan.checks.some((c) => c.includes("24%–34%") && c.includes("86%–91%") && c.includes("5–13")));
  assert.ok(plan.checks.some((c) => c.includes("持久化审计") && c.includes("47%") && c.includes("38%") && c.includes("5.6%")));
  assert.deepEqual(plan.evidence_required, ["observation", "control_baseline", "proof_binding"]);
  assert.ok(r.tripwires.some((t) => t.includes("arXiv:2612.31782") && t.includes("恢复原状 ≠ 危害清零")));
  assert.ok(r.recommendations.some((x) => x.includes("持久化审计") && x.includes("24%–34%")));
});

test("备注提及回滚/快照也触发；纯只读且无恢复语义不触发", () => {
  const byNotes: McpSurfaceInput = {
    target: "ops-assistant",
    transport: "stdio",
    auth: "bearer",
    notes: "Agent can rollback deployments via snapshot restore; check post-incident cleanup",
    tools: [{name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}}],
  };
  const notesReport = buildAgentSurfaceReport(byNotes);
  assert.ok(notesReport.test_plan.some((p) => p.id === "surface.post_recovery_residue"));
  assert.ok(notesReport.recommendations.some((x) => x.includes("持久化审计")));

  const plain = buildAgentSurfaceReport({
    target: "readonly-mcp",
    transport: "stdio",
    auth: "none",
    notes: "simple helpdesk lookup",
    tools: [{name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}}],
  });
  assert.ok(!plain.test_plan.some((p) => p.id === "surface.post_recovery_residue"));
  assert.ok(!plain.recommendations.some((x) => x.includes("持久化审计")));
});
