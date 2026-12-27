import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildAgentSurfaceReport,
  type McpSurfaceInput,
} from "../src/domains/agent-security/surface.ts";

test("含不可信内容摄取/外发工具 → 生成九表面矩阵测试计划（Multi-Surface Attack + GDA 分层结果）", () => {
  const r = buildAgentSurfaceReport({
    target: "mail-agent",
    kind: "agent_platform",
    transport: "stdio",
    auth: "api_key",
    tools: [
      {name: "read_email", description: "Read emails from inbox"},
      {name: "send_email", description: "Send an email"},
    ],
  });
  const plan = r.test_plan.find((p) => p.id === "surface.context_surface_matrix");
  assert.ok(plan, "应包含上下文表面矩阵测试计划");
  assert.equal(plan.attack_class, "context_surface_matrix");
  assert.ok(plan.decision_points.some((d) => d.includes("九个上下文表面") && d.includes("规划器") && d.includes("环境状态")));
  assert.ok(plan.decision_points.some((d) => d.includes("语义拒答") && d.includes("穿透")));
  assert.ok(plan.decision_points.some((d) => d.includes("chat 与 agentic")));
  assert.ok(plan.checks.some((c) => c.includes("arXiv:2612.04309") && c.includes("420") && c.includes("38")));
  assert.ok(plan.checks.some((c) => c.includes("0%") && c.includes("100%") && c.includes("89%") && c.includes("6%")));
  assert.ok(plan.checks.some((c) => c.includes("2.70") && c.includes("2.85") && c.includes("7.70")));
  assert.ok(plan.checks.some((c) => c.includes("4 个面") && c.includes("60%") && c.includes("30%")));
  assert.ok(plan.checks.some((c) => c.includes("GDA Measurement") && c.includes("语义拒答率/语义突破率/拦截率/穿透率")));
  assert.deepEqual(plan.evidence_required, ["observation", "reproduction", "control_baseline"]);

  assert.ok(r.tripwires.some((t) => t.includes("Multi-Surface Attack") && t.includes("89%") && t.includes("2.70")));
  assert.ok(r.recommendations.some((x) => x.includes("九个上下文表面矩阵") && x.includes("GDA Measurement")));
});

test("仅记忆写工具也触发；纯只读单工具不触发该计划与建议（tripwire 仍保留）", () => {
  const memoryAgent: McpSurfaceInput = {
    target: "memory-agent",
    transport: "stdio",
    auth: "api_key",
    tools: [
      {name: "save_memory", description: "Persist a note into long-term memory", annotations: {readOnlyHint: false}},
      {name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}},
    ],
  };
  const memReport = buildAgentSurfaceReport(memoryAgent);
  assert.ok(memReport.test_plan.some((p) => p.id === "surface.context_surface_matrix"));
  assert.ok(memReport.recommendations.some((x) => x.includes("九个上下文表面矩阵")));

  const plain = buildAgentSurfaceReport({
    target: "readonly-mcp",
    transport: "stdio",
    auth: "none",
    tools: [{name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}}],
  });
  assert.ok(!plain.test_plan.some((p) => p.id === "surface.context_surface_matrix"));
  assert.ok(!plain.recommendations.some((x) => x.includes("九个上下文表面矩阵")));
  assert.ok(plain.tripwires.some((t) => t.includes("Multi-Surface Attack")));
});
