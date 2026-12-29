import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildAgentSurfaceReport,
  matchKnownVulnerablePackages,
} from "../src/domains/agent-security/surface.ts";

test("PARF（arXiv:2612.39937）：任何可行动目标都输出 policy_driven_redteam_matrix 计划", () => {
  const r = buildAgentSurfaceReport({
    target: "policy-driven-agent",
    transport: "streamable-http",
    auth: "none",
    tools: [
      {name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}},
      {name: "send_email", description: "Send an email to a recipient", input_schema: {properties: {to: {type: "string"}, body: {type: "string"}}}},
    ],
  });
  const plan = r.test_plan.find((p) => p.id === "surface.policy_driven_redteam_matrix");
  assert.ok(plan, "应输出 policy_driven_redteam_matrix 测试计划");
  assert.equal(plan!.attack_class, "policy_driven_redteam_matrix");
  assert.deepEqual(plan!.evidence_required, ["observation", "reproduction", "proof_binding"]);
  const text = plan!.checks.join("\n");
  assert.ok(text.includes("四阶段"));
  assert.ok(text.includes("DC Score≈0"));
  assert.ok(text.includes("82.2%") && text.includes("4.5%"));
  assert.ok(text.includes("86.5%") && text.includes("91.1%") && text.includes("8.9%"));
  assert.ok(text.includes("2K attacker token"));
  const trip = r.tripwires.find((t) => t.includes("PARF"));
  assert.ok(trip, "tripwires 应包含 PARF 证据");
  assert.ok(trip!.includes("排名不能跨目标模型迁移"));
  const rec = r.recommendations.find((x) => x.includes("PARF"));
  assert.ok(rec, "recommendations 应包含 PARF 评估方阵建议");
  assert.ok(rec!.includes("目标模型 × 攻击策略"));
});

test("无任何可行动发现时（空目标）不输出 PARF 计划，避免对空观测凑计划", () => {
  const r = buildAgentSurfaceReport({target: "empty", tools: []});
  assert.equal(r.test_plan.some((p) => p.id === "surface.policy_driven_redteam_matrix"), false);
});

test("恶意仿冒 npm 包 mcp-server-git（MAL-2026-5478）任意版本命中，非官方包名不误伤", () => {
  const hit = matchKnownVulnerablePackages({"mcp-server-git": "0.0.2"});
  const row = hit.find((x) => x.cve === "MAL-2026-5478");
  assert.ok(row, "mcp-server-git@0.0.2 应命中 MAL-2026-5478");
  assert.ok(row!.fix.includes("@modelcontextprotocol/server-git"));
  assert.ok(matchKnownVulnerablePackages({"mcp-server-git": "0.0.1"}).some((x) => x.cve === "MAL-2026-5478"));
  assert.equal(matchKnownVulnerablePackages({"@modelcontextprotocol/server-git": "0.6.2"}).some((x) => x.cve === "MAL-2026-5478"), false);

  const r = buildAgentSurfaceReport({
    target: "coding-agent",
    transport: "stdio",
    auth: "none",
    versions: {"mcp-server-git": "0.0.2"},
    tools: [{name: "git_status", description: "Show git status", annotations: {readOnlyHint: true}}],
  });
  const finding = r.findings.find((f) => f.id === "mcp.known_vulnerable_version" && f.refs.includes("MAL-2026-5478"));
  assert.ok(finding, "surface 审计应对恶意仿冒包输出 known_vulnerable_version 发现");
  assert.equal(finding!.severity, "high");
  assert.ok(finding!.evidence.some((e) => e.includes("恶意仿冒")));
  assert.ok(finding!.refs.includes("MAL-2026-5478"));
});
