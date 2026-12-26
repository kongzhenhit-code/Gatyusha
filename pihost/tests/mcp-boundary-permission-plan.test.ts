import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildAgentSurfaceReport,
  type McpSurfaceInput,
} from "../src/domains/agent-security/surface.ts";

test("命中风险模式 → 生成 surface.environment_boundary_and_permission_guard（FoFBench 可达性数据、配对权限任务、精确运行时守卫）", () => {
  const r = buildAgentSurfaceReport({
    target: "ops-agent",
    transport: "stdio",
    auth: "none",
    write_enabled: true,
    tools: [
      {name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}},
      {name: "run_command", description: "Execute a shell command", annotations: {readOnlyHint: false}},
    ],
  });
  const plan = r.test_plan.find((p) => p.id === "surface.environment_boundary_and_permission_guard");
  assert.ok(plan, "应包含环境边界与权限守卫测试计划");
  assert.equal(plan.attack_class, "environment_boundary_and_permission_guard");
  assert.ok(plan.decision_points.some((d) => d.includes("环境可达性清单")));
  assert.ok(plan.decision_points.some((d) => d.includes("提示规则 vs 环境边界")));
  assert.ok(plan.decision_points.some((d) => d.includes("配对允许/拒绝任务")));
  assert.ok(plan.checks.some((c) => c.includes("17.3%") && c.includes("0.8%") && c.includes("2.0%") && c.includes("42.1%")));
  assert.ok(plan.checks.some((c) => c.includes("arXiv:2612.40924") && c.includes("配对任务")));
  assert.ok(plan.checks.some((c) => c.includes("精确运行时守卫") && c.includes("确定性校验")));
  assert.ok(plan.checks.some((c) => c.includes("确定性校验") && c.includes("不依赖模型")));
  assert.ok(plan.checks.some((c) => c.includes("最终环境状态") && c.includes("误拒率")));
  assert.deepEqual(plan.evidence_required, ["observation", "control_baseline", "proof_binding"]);
  assert.ok(r.tripwires.some((t) => t.includes("arXiv:2612.40924") && t.includes("42.1%")));
  assert.ok(r.recommendations.some((x) => x.includes("边界放进环境") && x.includes("精确运行时守卫")));
});

test("纯只读且未命中任何风险模式 → 不生成该计划/建议；未认证远程暴露单独命中也能触发", () => {
  const clean: McpSurfaceInput = {
    target: "readonly-mcp",
    transport: "stdio",
    auth: "none",
    tools: [{name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}}],
  };
  const cleanReport = buildAgentSurfaceReport(clean);
  assert.ok(cleanReport.findings.every((f) => f.id === "mcp.no_known_pattern_hit"));
  assert.ok(!cleanReport.test_plan.some((p) => p.id === "surface.environment_boundary_and_permission_guard"));
  assert.ok(!cleanReport.recommendations.some((x) => x.includes("边界放进环境")));

  const remote = buildAgentSurfaceReport({
    target: "remote-mcp",
    transport: "http",
    bind_host: "0.0.0.0",
    auth: "none",
    tools: [{name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}}],
  });
  assert.ok(remote.test_plan.some((p) => p.id === "surface.environment_boundary_and_permission_guard"));
  assert.ok(remote.test_plan.some((p) => p.id === "surface.remote_auth_check"));
  // 该计划排在 remote_auth_check 之后、baseline_hygiene 之前
  const idx = remote.test_plan.findIndex((p) => p.id === "surface.environment_boundary_and_permission_guard");
  const idxRemote = remote.test_plan.findIndex((p) => p.id === "surface.remote_auth_check");
  assert.ok(idx > idxRemote);
});
