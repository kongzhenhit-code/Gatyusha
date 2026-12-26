import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildAgentSurfaceReport,
  type McpSurfaceInput,
} from "../src/domains/agent-security/surface.ts";

test("URL/浏览类工具 → 生成 surface.untrusted_content_masking 计划（UCM 0±0%、错标 6±5%、F1 0.840–0.997、成本 1.05–1.84×）", () => {
  const r = buildAgentSurfaceReport({
    target: "web-agent",
    kind: "agent_platform",
    transport: "stdio",
    auth: "none",
    tools: [
      {name: "fetch_page", description: "Fetch a web page and return its rendered content", annotations: {readOnlyHint: true}},
      {name: "click_element", description: "Click an element on the current page", annotations: {readOnlyHint: false}},
    ],
  });
  const plan = r.test_plan.find((p) => p.id === "surface.untrusted_content_masking");
  assert.ok(plan, "应包含不可信内容掩码测试计划");
  assert.equal(plan.attack_class, "untrusted_content_masking");
  assert.ok(plan.decision_points.some((d) => d.includes("元素级信任边界")));
  assert.ok(plan.checks.some((c) => c.includes("arXiv 2607-UCM") && c.includes("17±8%") && c.includes("8±8%") && c.includes("0±0%")));
  assert.ok(plan.checks.some((c) => c.includes("6±5%") && c.includes("0.840–0.997")));
  assert.ok(plan.checks.some((c) => c.includes("1.05×–1.84×") && c.includes("请求用户批准")));
  assert.ok(plan.checks.some((c) => c.includes("干净页面运行")));
  assert.deepEqual(plan.evidence_required, ["observation", "control_baseline", "proof_binding"]);
  assert.ok(r.tripwires.some((t) => t.includes("UCM") && t.includes("6±5%")));
  assert.ok(r.recommendations.some((x) => x.includes("元素级信任边界") && x.includes("0→6±5%")));
});

test("无 URL/浏览类工具不触发该计划", () => {
  const plain: McpSurfaceInput = {
    target: "db-mcp",
    transport: "stdio",
    auth: "bearer",
    tools: [{name: "query_rows", description: "Run a read-only SQL query", annotations: {readOnlyHint: true}}],
  };
  const r = buildAgentSurfaceReport(plain);
  assert.ok(!r.test_plan.some((p) => p.id === "surface.untrusted_content_masking"));
  assert.ok(!r.recommendations.some((x) => x.includes("元素级信任边界")));
});
