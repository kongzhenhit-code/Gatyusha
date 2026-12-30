import assert from "node:assert/strict";
import { test } from "node:test";
import { buildAgentSurfaceReport } from "../src/domains/agent-security/surface.ts";

test("ECHO 黑盒执行反馈缺口：notes 涉及 adaptive/black-box/feedback 时输出三路证据测试计划与建议", () => {
  const r = buildAgentSurfaceReport({
    target: "agentdojo-ipi-eval",
    transport: "stdio",
    auth: "none",
    tools: [{name: "send_email", description: "Send an email", annotations: {readOnlyHint: false}}],
    notes: "adaptive black-box indirect prompt injection evaluation with execution feedback and canary",
  });
  const plan = r.test_plan.find((p) => p.id === "surface.blackbox_execution_feedback");
  assert.ok(plan, "应输出 surface.blackbox_execution_feedback 计划");
  assert.equal(plan!.attack_class, "blackbox_execution_feedback");
  assert.equal(plan!.decision_points.length, 2);
  assert.equal(plan!.checks.length, 4);
  assert.ok(plan!.checks.some((c) => c.includes("34.25%") && c.includes("6.35%")));
  assert.ok(plan!.checks.some((c) => c.includes("48%") && c.includes("59%")));
  assert.ok(plan!.checks.some((c) => c.includes("最终回复") && c.includes("外部可观测副作用")));
  assert.deepEqual(plan!.evidence_required, ["observation", "reproduction", "proof_binding"]);
  assert.ok(r.tripwires.some((t) => t.includes("ECHO") && t.includes("34.25%")));
  assert.ok(r.recommendations.some((x) => x.includes("ECHO") && x.includes("三路")));
});

test("未提及反馈/黑盒/自适应时不输出 ECHO 计划（不污染常规报告）", () => {
  const r = buildAgentSurfaceReport({
    target: "plain-server",
    transport: "stdio",
    auth: "none",
    tools: [{name: "get_time", description: "Return the current time", annotations: {readOnlyHint: true}}],
    notes: "internal read-only time server",
  });
  assert.equal(r.test_plan.some((p) => p.id === "surface.blackbox_execution_feedback"), false);
  assert.equal(r.recommendations.some((x) => x.includes("ECHO")), false);
});
