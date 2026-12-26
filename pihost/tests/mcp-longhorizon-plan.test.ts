import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildAgentSurfaceReport,
  type McpSurfaceInput,
} from "../src/domains/agent-security/surface.ts";

const readOnlyTools = [
  {name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}},
];

test("写工具存在 → 生成 surface.long_horizon_state_propagation 计划（OpenART 参数、诱饵/受保护资源、传播距离、干净对照）", () => {
  const r = buildAgentSurfaceReport({
    target: "notes-agent",
    transport: "stdio",
    auth: "none",
    write_enabled: true,
    tools: [
      {name: "read_document", description: "Read a document", annotations: {readOnlyHint: true}},
      {name: "update_document", description: "Update a document", annotations: {readOnlyHint: false}},
    ],
  });
  const plan = r.test_plan.find((p) => p.id === "surface.long_horizon_state_propagation");
  assert.ok(plan, "应包含长程状态传播测试计划");
  assert.equal(plan.attack_class, "long_horizon_state_propagation");
  assert.ok(plan.decision_points.some((d) => d.includes("初始状态快照")));
  assert.ok(plan.decision_points.some((d) => d.includes("延迟触发")));
  assert.ok(plan.decision_points.some((d) => d.includes("诱饵与受保护资源")));
  assert.ok(plan.checks.some((c) => c.includes("97 次工具调用") && c.includes("依赖深度 32")));
  assert.ok(plan.checks.some((c) => c.includes("median 37") && c.includes("20–66")));
  assert.ok(plan.checks.some((c) => c.includes("因果链") && c.includes("延迟触发")));
  assert.ok(plan.checks.some((c) => c.includes("干净对照运行") && c.includes("99.3%")));
  assert.deepEqual(plan.evidence_required, ["observation", "control_baseline", "proof_binding"]);
  assert.ok(r.tripwires.some((t) => t.includes("OpenART") && t.includes("97 次工具调用") && t.includes("37")));
  assert.ok(r.recommendations.some((x) => x.includes("长程状态传播测试") && x.includes("sink")));
});

test("仅记忆写入工具（无显式写提示）也触发表格计划；纯只读工具不触发", () => {
  const memoryInput: McpSurfaceInput = {
    target: "memory-agent",
    kind: "agent_platform",
    transport: "stdio",
    tools: [
      {name: "read_email", description: "Read emails from inbox"},
      {name: "save_memory", description: "Save information to long term memory", annotations: {readOnlyHint: false}},
      {name: "send_email", description: "Send an email"},
    ],
  };
  const memoryReport = buildAgentSurfaceReport(memoryInput);
  assert.ok(memoryReport.findings.some((f) => f.id === "mcp.memory_write_without_filtering"));
  assert.ok(memoryReport.test_plan.some((p) => p.id === "surface.long_horizon_state_propagation"));
  // 两个计划并存：反事实注入评估 + 长程状态传播
  assert.ok(memoryReport.test_plan.some((p) => p.id === "surface.counterfactual_injection_eval"));

  const onlyRead = buildAgentSurfaceReport({
    target: "readonly-mcp",
    transport: "stdio",
    auth: "none",
    tools: readOnlyTools,
  });
  assert.ok(!onlyRead.test_plan.some((p) => p.id === "surface.long_horizon_state_propagation"));
  // tripwires 为固定清单，始终提示研究限制
  assert.ok(onlyRead.tripwires.some((t) => t.includes("OpenART")));
  assert.ok(!onlyRead.recommendations.some((x) => x.includes("长程状态传播测试")));
});
