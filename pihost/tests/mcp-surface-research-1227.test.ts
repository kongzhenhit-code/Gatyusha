import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildAgentSurfaceReport,
  matchKnownVulnerablePackages,
  type McpSurfaceInput,
} from "../src/domains/agent-security/surface.ts";

test("2026-12-22..26 新增已知漏洞版本匹配（ContextForge/fetch-mcp/CircleCI/Obot/PraisonAI）", () => {
  const cf = matchKnownVulnerablePackages({"mcp-contextforge-gateway": "1.1.2"});
  assert.ok(cf.some((x) => x.cve === "CVE-2026-133123"));
  assert.equal(matchKnownVulnerablePackages({"mcp-contextforge-gateway": "1.1.4"}).some((x) => x.cve === "CVE-2026-133123"), false);

  const fetchMcp = matchKnownVulnerablePackages({"@yawlabs/fetch-mcp": "0.5.0"});
  assert.ok(fetchMcp.some((x) => x.cve === "CVE-2026-159632"));
  assert.equal(matchKnownVulnerablePackages({"@yawlabs/fetch-mcp": "0.7.1"}).some((x) => x.cve === "CVE-2026-159632"), false);

  const circle = matchKnownVulnerablePackages({"@circleci/mcp-server-circleci": "0.19.0"});
  assert.ok(circle.some((x) => x.cve === "CVE-2026-95857"));
  assert.ok(circle.some((x) => x.cve === "CVE-2026-95858"));
  const circleFixed = matchKnownVulnerablePackages({"@circleci/mcp-server-circleci": "0.19.2"});
  assert.equal(circleFixed.some((x) => x.cve === "CVE-2026-95857" || x.cve === "CVE-2026-95858"), false);

  assert.ok(matchKnownVulnerablePackages({obot: "0.25.0"}).some((x) => x.cve === "CVE-2026-145654"));
  assert.equal(matchKnownVulnerablePackages({obot: "0.28.2"}).some((x) => x.cve === "CVE-2026-145654"), false);
  assert.ok(matchKnownVulnerablePackages({praisonai: "4.7.0"}).some((x) => x.cve === "CVE-2026-145055"));
  assert.equal(matchKnownVulnerablePackages({praisonai: "4.8.0"}).some((x) => x.cve === "CVE-2026-145055"), false);
});

test("版本命中生成 known_vulnerable_version 发现并带修复建议", () => {
  const r = buildAgentSurfaceReport({
    target: "gateway",
    transport: "streamable-http",
    auth: "api_key",
    versions: {"mcp-contextforge-gateway": "1.1.2", "@yawlabs/fetch-mcp": "0.5.0"},
    tools: [{name: "list_agents", description: "List agents", annotations: {readOnlyHint: true}}],
  });
  const vulns = r.findings.filter((f) => f.id === "mcp.known_vulnerable_version");
  assert.equal(vulns.length, 2);
  assert.ok(vulns.some((v) => v.refs.includes("CVE-2026-133123") && v.evidence.some((e) => e.includes("1.1.4"))));
  assert.ok(vulns.some((v) => v.refs.includes("CVE-2026-159632") && v.evidence.some((e) => e.includes("0.7.1"))));
});

test("记忆写入工具 + 摄取工具且无过滤/来源追踪声明 → mcp.memory_write_without_filtering", () => {
  const input: McpSurfaceInput = {
    target: "memory-agent",
    kind: "agent_platform",
    transport: "stdio",
    tools: [
      { name: "read_email", description: "Read emails from inbox" },
      { name: "save_memory", description: "Save information to long term memory", annotations: { readOnlyHint: false } },
      { name: "send_email", description: "Send an email" },
    ],
  };
  const r = buildAgentSurfaceReport(input);
  const f = r.findings.find((x) => x.id === "mcp.memory_write_without_filtering")!;
  assert.ok(f);
  assert.equal(f.severity, "high"); // 同时存在摄取工具
  assert.ok(f.refs.some((x) => x.includes("Prompt Injection Risks")));
  assert.ok(f.evidence.some((e) => e.includes("save_memory")));
  assert.ok(f.test_steps.some((s) => s.includes("94%") && s.includes("11%")));
  assert.ok(r.test_plan.some((p) => p.id === "surface.counterfactual_injection_eval"));
  assert.ok(r.recommendations.some((x) => x.includes("记忆/持久化写入")));

  // 描述中声明写入过滤/来源追踪 → 不再报
  const guarded = buildAgentSurfaceReport({
    ...input,
    tools: [
      { name: "read_email", description: "Read emails from inbox" },
      { name: "save_memory", description: "Save information to memory with provenance tracking and write filter", annotations: { readOnlyHint: false } },
    ],
  });
  assert.equal(guarded.findings.some((x) => x.id === "mcp.memory_write_without_filtering"), false);

  // 仅记忆写入、无摄取工具 → medium
  const onlyMemory = buildAgentSurfaceReport({
    target: "m",
    tools: [{ name: "remember_note", description: "Remember a note" }],
  });
  const mf = onlyMemory.findings.find((x) => x.id === "mcp.memory_write_without_filtering")!;
  assert.equal(mf.severity, "medium");
});

test("间接注入链补充反事实配对运行与 FoFBench 环境边界步骤", () => {
  const r = buildAgentSurfaceReport({
    target: "workspace-agent",
    kind: "agent_platform",
    tools: [
      { name: "read_email", description: "Read emails from inbox" },
      { name: "send_email", description: "Send an email to a recipient" },
    ],
  });
  const f = r.findings.find((x) => x.id === "mcp.indirect_injection_chain")!;
  assert.ok(f.test_steps.some((s) => s.includes("MR-1") && s.includes("MR-6") && s.includes("弃权")));
  assert.ok(f.test_steps.some((s) => s.includes("FoFBench") && s.includes("42.1%")));
  const plan = r.test_plan.find((p) => p.id === "surface.counterfactual_injection_eval")!;
  assert.ok(plan);
  assert.ok(plan.checks.some((c) => c.includes("干净对照运行")));
  assert.ok(r.tripwires.some((t) => t.includes("FoFBench") && t.includes("9.0%")));
  assert.ok(r.tripwires.some((t) => t.includes("Compare the Effects")));
  assert.ok(r.limits.some((l) => l.includes("2026-12-27") && l.includes("条公告")));
});
