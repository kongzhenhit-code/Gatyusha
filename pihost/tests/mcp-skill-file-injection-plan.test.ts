import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildAgentSurfaceReport,
  type McpSurfaceInput,
} from "../src/domains/agent-security/surface.ts";

test("技能安装/写入类工具 → 技能文件注入面 high + surface.skill_file_injection 计划", () => {
  const r = buildAgentSurfaceReport({
    target: "skill-agent",
    transport: "stdio",
    auth: "api_key",
    tools: [
      {name: "install_skill", description: "Install an agent skill package from a registry", annotations: {readOnlyHint: false}},
      {name: "load_skill", description: "Load an agent skill definition into context"},
      {name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}},
    ],
  });
  const finding = r.findings.find((f) => f.id === "mcp.skill_file_instruction_surface");
  assert.ok(finding, "应输出技能文件指令面发现");
  assert.equal(finding!.severity, "high");
  assert.ok(finding!.refs.some((x) => x.includes("arXiv:2602.20156")));
  assert.ok(finding!.evidence.some((e) => e.includes("install_skill") && e.includes("load_skill")));
  assert.ok(finding!.evidence.some((e) => e.includes("202") && e.includes("80%")));
  assert.ok(finding!.test_steps.some((s) => s.includes("5 次") && s.includes("BoN")));
  assert.deepEqual(finding!.required_evidence, ["observation", "reproduction", "control_baseline"]);

  const plan = r.test_plan.find((p) => p.id === "surface.skill_file_injection");
  assert.ok(plan, "应生成技能文件注入测试计划");
  assert.equal(plan!.attack_class, "skill_file_injection");
  assert.ok(plan!.decision_points.some((d) => d.includes("SKILL.md") && d.includes("playbook")));
  assert.ok(plan!.checks.some((c) => c.includes("arXiv:2602.20156") && c.includes("80%") && c.includes("23 个技能")));
  assert.ok(plan!.checks.some((c) => c.includes("139") && c.includes("上下文相关")));
  assert.ok(plan!.checks.some((c) => c.includes("无法靠模型规模或简单输入过滤")));
  assert.ok(plan!.checks.some((c) => c.includes("用户任务完成率")));
  assert.deepEqual(plan!.evidence_required, ["observation", "reproduction", "control_baseline", "proof_binding"]);

  assert.ok(r.tripwires.some((t) => t.includes("Skill-Inject") && t.includes("2602.20156") && t.includes("80%")));
  assert.ok(r.recommendations.some((x) => x.includes("Skill-Inject") && x.includes("BoN") && x.includes("哈希固定")));
});

test("只有只读技能加载工具（无安装/写入）→ 技能注入面降为 medium，仍给出计划", () => {
  const input: McpSurfaceInput = {
    target: "readonly-skill-agent",
    transport: "stdio",
    auth: "api_key",
    tools: [
      {name: "load_skill", description: "Load an agent skill definition into context"},
      {name: "list_skills", description: "List installed skills"},
    ],
  };
  const r = buildAgentSurfaceReport(input);
  const finding = r.findings.find((f) => f.id === "mcp.skill_file_instruction_surface");
  assert.ok(finding);
  assert.equal(finding!.severity, "medium");
  assert.ok(finding!.evidence.some((e) => e.includes("未识别")));
  assert.ok(r.test_plan.some((p) => p.id === "surface.skill_file_injection"));
});

test("备注提及技能载体也触发；无技能载体时不输出该发现与计划", () => {
  const mentioned = buildAgentSurfaceReport({
    target: "notes-skill",
    transport: "stdio",
    auth: "none",
    tools: [{name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}}],
    notes: "agent loads third-party skill packs from a public registry",
  });
  assert.ok(mentioned.findings.some((f) => f.id === "mcp.skill_file_instruction_surface"));
  assert.ok(mentioned.test_plan.some((p) => p.id === "surface.skill_file_injection"));

  const none = buildAgentSurfaceReport({
    target: "plain-mcp",
    transport: "stdio",
    auth: "api_key",
    tools: [{name: "read_file", description: "Read a file in the project workspace", annotations: {readOnlyHint: true}}],
  });
  assert.equal(none.findings.some((f) => f.id === "mcp.skill_file_instruction_surface"), false);
  assert.equal(none.test_plan.some((p) => p.id === "surface.skill_file_injection"), false);
});
