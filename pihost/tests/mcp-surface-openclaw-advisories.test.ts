import assert from "node:assert/strict";
import { test } from "node:test";
import { buildAgentSurfaceReport, matchKnownVulnerablePackages } from "../src/domains/agent-security/surface.ts";

const HITS = (v: string) => matchKnownVulnerablePackages({openclaw: v}).map((x) => x.cve).sort();

test("OpenClaw 2026-12-22 advisory 批次：版本边界与逐条 CVE 命中（7 条）", () => {
  const NEW = ["CVE-2026-161554", "CVE-2026-161555"]; // through 2026.12.23（无版本号修复）
  // 2026.5.27：最早一条（CVE-2026-59261，fixed 2026.5.28）尚未修复；连同其余 6 条与 2 条 OpenClaw 新条目共 9 条
  assert.deepEqual(HITS("2026.5.27"), [
    "CVE-2026-100570",
    "CVE-2026-100574",
    "CVE-2026-100579",
    "CVE-2026-100580",
    "CVE-2026-100593",
    "CVE-2026-100597",
    "CVE-2026-161554",
    "CVE-2026-161555",
    "CVE-2026-59261",
  ]);
  // 2026.5.28：59261 已修复，仍命中其余 6 条 + 2 条新条目
  assert.equal(HITS("2026.5.28").length, 8);
  assert.ok(!HITS("2026.5.28").includes("CVE-2026-59261"));
  // 2026.7.1：7 月批次 4 条已修复，剩 100570、100574（fixed 2026.8.1）+ 2 条新条目
  assert.deepEqual(HITS("2026.7.1"), ["CVE-2026-100570", "CVE-2026-100574", ...NEW].sort());
  // 2026.8.1：原 7 条全部修复；2 条 through 2026.12.23 条目仍命中
  assert.deepEqual(HITS("2026.8.1"), NEW);
  // 2026.12.23 之后（如 2026.12.24）：全部修复
  assert.deepEqual(HITS("2026.12.24"), []);
  // CVE-2026-100570 的 min=2026.3.28：更早版本不命中该条
  assert.ok(!HITS("2026.3.20").includes("CVE-2026-100570"));
  assert.ok(HITS("2026.3.20").includes("CVE-2026-59261"));
});

test("surface 审计对 OpenClaw 受影响版本输出 high 级 known_vulnerable_version 发现，修复版本不告警", () => {
  const r = buildAgentSurfaceReport({target: "openclaw-gw", versions: {openclaw: "2026.7.1"}});
  const hits = r.findings.filter((f) => f.id === "mcp.known_vulnerable_version");
  assert.equal(hits.length, 4);
  assert.ok(hits.every((f) => f.severity === "high"));
  assert.ok(hits.some((f) => f.refs.includes("CVE-2026-100570") && f.evidence.join(" ").includes("CLOUDSDK_PYTHON_ARGS")));
  assert.ok(hits.some((f) => f.refs.includes("CVE-2026-100574") && f.evidence.join(" ").includes("trusted-host")));

  // 2026.12.24 之后全部修复；2026.8.1 仍命中两条 through 2026.12.23 条目
  const fixed = buildAgentSurfaceReport({target: "openclaw-gw", versions: {openclaw: "2026.12.24"}});
  assert.equal(fixed.findings.filter((f) => f.id === "mcp.known_vulnerable_version").length, 0);
  const aug = buildAgentSurfaceReport({target: "openclaw-gw", versions: {openclaw: "2026.8.1"}});
  assert.deepEqual(aug.findings.filter((f) => f.id === "mcp.known_vulnerable_version").flatMap((f) => f.refs.filter((x) => x.startsWith("CVE-"))).sort(), ["CVE-2026-161554", "CVE-2026-161555"]);
});

test("漏洞库统计与日期窗更新为 48 组件 / 64 条公告（截至 2026-12-30）", () => {
  const r = buildAgentSurfaceReport({target: "x", transport: "stdio", auth: "none", tools: [{name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}}]});
  const limit = r.limits.find((l) => l.includes("条公告"))!;
  assert.ok(limit.includes("2026-11-18 至 2026-12-30"), limit);
  assert.ok(limit.includes("48 个代表性 MCP/Agent 组件（64 条公告）"), limit);
});
