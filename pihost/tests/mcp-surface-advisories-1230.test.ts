import assert from "node:assert/strict";
import { test } from "node:test";
import { buildAgentSurfaceReport, matchKnownVulnerablePackages } from "../src/domains/agent-security/surface.ts";

const HITS = (pkg: string, ver: string) => matchKnownVulnerablePackages({[pkg]: ver}).map((x) => x.cve);

test("Pulumi MCP Server：0.1.6–<0.3.0 命中未认证 RCE（critical）与参数注入；0.3.0 修复", () => {
  assert.deepEqual(HITS("@pulumi/mcp-server", "0.2.9").sort(), ["CVE-2026-82515", "CVE-2026-82516"]);
  assert.deepEqual(HITS("@pulumi/mcp-server", "0.1.5"), ["CVE-2026-82516"]);
  assert.deepEqual(HITS("@pulumi/mcp-server", "0.3.0"), []);
  const r = buildAgentSurfaceReport({target: "pulumi-mcp", transport: "http", versions: {"@pulumi/mcp-server": "0.2.9"}});
  const critical = r.findings.find((f) => f.id === "mcp.known_vulnerable_version" && f.refs.includes("CVE-2026-82515"))!;
  assert.equal(critical.severity, "critical");
  const medium = r.findings.find((f) => f.id === "mcp.known_vulnerable_version" && f.refs.includes("CVE-2026-82516"))!;
  assert.equal(medium.severity, "high");
});

test("MCP TypeScript SDK 1.x/2.x 两个分支：CVE-2026-160880 边界（1.30.1 / 2.1.0 修复）", () => {
  assert.deepEqual(HITS("@modelcontextprotocol/sdk", "1.10.0"), ["CVE-2026-160880"]);
  assert.deepEqual(HITS("@modelcontextprotocol/sdk", "1.30.0"), ["CVE-2026-160880"]);
  assert.deepEqual(HITS("@modelcontextprotocol/sdk", "1.30.1"), []);
  assert.deepEqual(HITS("@modelcontextprotocol/sdk", "1.9.9"), []);
  assert.deepEqual(HITS("@modelcontextprotocol/sdk", "2.0.0"), ["CVE-2026-160880"]);
  assert.deepEqual(HITS("@modelcontextprotocol/sdk", "2.1.0"), []);
});

test("Coder / vibe-kanban / ecc-universal / mcporter 版本边界", () => {
  assert.deepEqual(HITS("coder", "2.37.15"), ["CVE-2026-162053"]);
  assert.deepEqual(HITS("coder", "2.38.0"), []);
  assert.deepEqual(HITS("vibe-kanban", "0.1.46"), ["CVE-2026-160695"]);
  assert.deepEqual(HITS("vibe-kanban", "0.1.47"), []);
  assert.deepEqual(HITS("ecc-universal", "1.9.0"), ["CVE-2026-160584"]);
  assert.deepEqual(HITS("ecc-universal", "2.2.2"), []);
  assert.deepEqual(HITS("mcporter", "0.11.0"), ["CVE-2026-159434"]);
  assert.deepEqual(HITS("mcporter", "0.20.1"), []);
});

test("无版本号修复条目的保守命中：gmail-mcp-server / godot-mcp / openclaw through 2026.12.23", () => {
  assert.deepEqual(HITS("gmail-mcp-server", "1.1.10"), ["CVE-2026-161558"]);
  assert.deepEqual(HITS("gmail-mcp-server", "1.1.11"), ["CVE-2026-161558"]);
  assert.deepEqual(HITS("gmail-mcp-server", "1.1.9"), []);
  assert.deepEqual(HITS("gmail-mcp-server", "1.2.0"), []);
  assert.deepEqual(HITS("godot-mcp", "0.1.1"), ["CVE-2026-161559"]);
  assert.deepEqual(HITS("godot-mcp", "0.1.2"), []);
  assert.deepEqual(HITS("openclaw", "2026.12.23").sort(), ["CVE-2026-161554", "CVE-2026-161555"]);
  assert.deepEqual(HITS("openclaw", "2026.12.24"), []);
});

test("其余新条目：wp 插件 / PhoneBox / Skyphone 命中与泄漏修复建议", () => {
  assert.deepEqual(HITS("ai-workflow-automation-ai-agent-hub", "2.0.9"), ["CVE-2026-159313"]);
  assert.deepEqual(HITS("ai-workflow-automation-ai-agent-hub", "2.0.10"), []);
  assert.deepEqual(HITS("phonebox", "0.13.2"), ["CVE-2026-161872"]);
  assert.deepEqual(HITS("skyphone", "0.3.4"), ["CVE-2026-161875"]);
  assert.deepEqual(HITS("skyphone", "0.3.5"), []);
  // 无版本号修复的条目在 evidence 中提示 commit 已修但无版本号，避免误以为未修复
  const r = buildAgentSurfaceReport({target: "gmail-mcp", versions: {"gmail-mcp-server": "1.1.11"}});
  const f = r.findings.find((x) => x.id === "mcp.known_vulnerable_version")!;
  assert.ok(f.refs.includes("CVE-2026-161558"));
  assert.ok(f.evidence.join(" ").includes("95071e7"));
});
