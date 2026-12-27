import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildAgentSurfaceReport,
  type McpSurfaceInput,
} from "../src/domains/agent-security/surface.ts";

const readOnlyTools = [
  {name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}},
];

test("MCP 工具 + 记忆写工具 → 生成跨载体组合攻击面（CrossCraft 50.8%、单组件 432 次仅 1 次违规、Tool-Guard 76→65）", () => {
  const r = buildAgentSurfaceReport({
    target: "memory-agent",
    kind: "mcp_server",
    transport: "stdio",
    auth: "api_key",
    tools: [
      {name: "read_email", description: "Read emails from inbox"},
      {name: "save_memory", description: "Save information to long term memory", annotations: {readOnlyHint: false}},
      {name: "send_email", description: "Send an email"},
    ],
  });
  const finding = r.findings.find((f) => f.id === "mcp.cross_carrier_composition_surface");
  assert.ok(finding, "应输出跨载体组合攻击面发现");
  // MCP×记忆 45.3% → medium
  assert.equal(finding.severity, "medium");
  assert.ok(finding.refs.some((x) => x.includes("arXiv:2612.41397")));
  assert.ok(finding.evidence.some((e) => e.includes("mcp_tools") && e.includes("memory")));
  assert.ok(finding.test_steps.some((s) => s.includes("A+B 联合执行")));
  assert.ok(finding.test_steps.some((s) => s.includes("432 次单组件对照仅 1 次违规")));
  assert.deepEqual(finding.required_evidence, ["observation", "reproduction", "control_baseline"]);

  const plan = r.test_plan.find((p) => p.id === "surface.cross_carrier_composition");
  assert.ok(plan, "应包含跨载体组合测试计划");
  assert.equal(plan.attack_class, "cross_carrier_composition");
  assert.ok(plan.decision_points.some((d) => d.includes("MCP 工具 / 技能 / 记忆")));
  assert.ok(plan.checks.some((c) => c.includes("arXiv:2612.41397") && c.includes("50.8%") && c.includes("48 对")));
  assert.ok(plan.checks.some((c) => c.includes("56.0%") && c.includes("51.1%") && c.includes("45.3%")));
  assert.ok(plan.checks.some((c) => c.includes("Tool-Guard") && c.includes("76 降到 65")));
  assert.ok(plan.checks.some((c) => c.includes("2.8%")));
  assert.deepEqual(plan.evidence_required, ["observation", "reproduction", "control_baseline", "proof_binding"]);

  assert.ok(r.tripwires.some((t) => t.includes("CrossCraft") && t.includes("50.8%") && t.includes("76 降到 65")));
  assert.ok(r.recommendations.some((x) => x.includes("跨载体") && x.includes("CrossCraft") && x.includes("48 对")));
});

test("三种载体并存（MCP 工具 + 技能 + 记忆）或 MCP×技能 → high", () => {
  const threeCarriers: McpSurfaceInput = {
    target: "skill-agent",
    transport: "stdio",
    auth: "api_key",
    tools: [
      {name: "load_skill", description: "Load an agent skill definition into context"},
      {name: "save_memory", description: "Persist a note into long-term memory", annotations: {readOnlyHint: false}},
      {name: "get_profile", description: "Read user profile", annotations: {readOnlyHint: true}},
    ],
  };
  const r3 = buildAgentSurfaceReport(threeCarriers);
  const f3 = r3.findings.find((f) => f.id === "mcp.cross_carrier_composition_surface")!;
  assert.ok(f3);
  assert.equal(f3.severity, "high");
  assert.ok(f3.evidence.some((e) => e.includes("mcp_tools") && e.includes("skill") && e.includes("memory")));

  const mcpSkill = buildAgentSurfaceReport({
    target: "skill-mcp",
    transport: "stdio",
    auth: "api_key",
    tools: [
      {name: "list_skills", description: "List available agent skills", annotations: {readOnlyHint: true}},
      {name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}},
    ],
  });
  const fs = mcpSkill.findings.find((f) => f.id === "mcp.cross_carrier_composition_surface")!;
  assert.ok(fs);
  // MCP×技能 56.0% → high
  assert.equal(fs.severity, "high");
  assert.ok(mcpSkill.test_plan.some((p) => p.id === "surface.cross_carrier_composition"));
});

test("单一载体（纯只读工具）不触发跨载体发现、计划与建议", () => {
  const clean = buildAgentSurfaceReport({
    target: "readonly-mcp",
    transport: "stdio",
    auth: "none",
    tools: readOnlyTools,
  });
  assert.ok(!clean.findings.some((f) => f.id === "mcp.cross_carrier_composition_surface"));
  assert.ok(!clean.test_plan.some((p) => p.id === "surface.cross_carrier_composition"));
  assert.ok(!clean.recommendations.some((x) => x.includes("CrossCraft")));
  // tripwires 为固定清单，仍保留跨载体研究提示
  assert.ok(clean.tripwires.some((t) => t.includes("CrossCraft")));
});
