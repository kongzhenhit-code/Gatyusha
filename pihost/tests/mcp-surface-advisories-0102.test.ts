import assert from "node:assert/strict";
import { test } from "node:test";
import { buildAgentSurfaceReport, matchKnownVulnerablePackages } from "../src/domains/agent-security/surface.ts";

const HITS = (pkg: string, ver: string) => matchKnownVulnerablePackages({[pkg]: ver}).map((x) => x.cve);

test("第 9 轮（2026-12-28..2027-01-02）：Data-Analysis-Agent 未认证 MCP 注册 RCE、AgentBox git remote 注入、Guaardvark 未认证 swarm", () => {
  assert.deepEqual(HITS("data-analysis-agent", "1.7.1"), ["CVE-2026-163973"]);
  assert.deepEqual(HITS("data-analysis-agent", "1.7.2"), []);
  assert.deepEqual(HITS("agentbox", "0.38.9"), ["CVE-2026-163684"]);
  assert.deepEqual(HITS("agentbox", "0.39.0"), []);
  assert.deepEqual(HITS("guaardvark", "3.5.2"), ["CVE-2026-163464"]);
  assert.deepEqual(HITS("guaardvark", "3.6.0"), []);

  const r = buildAgentSurfaceReport({
    target: "data-analysis-agent",
    versions: {"data-analysis-agent": "1.7.1"},
  });
  const f = r.findings.find((x) => x.id === "mcp.known_vulnerable_version" && x.refs.includes("CVE-2026-163973"))!;
  assert.equal(f.severity, "critical");
});

test("第 9 轮：StarRocks MCP eval 注入、MCP Registry 两条、Kilo CLI、MCPHub、Cua", () => {
  assert.deepEqual(HITS("mcp-server-starrocks", "0.4.0"), ["CVE-2026-163493"]);
  assert.deepEqual(HITS("mcp-server-starrocks", "0.5.0"), []);
  assert.deepEqual(HITS("mcp-registry", "1.8.43").sort(), ["CVE-2026-162304", "CVE-2026-163682"]);
  assert.deepEqual(HITS("mcp-registry", "1.8.44"), ["CVE-2026-162304"]);
  assert.deepEqual(HITS("mcp-registry", "1.8.57"), []);
  assert.deepEqual(HITS("kilocode", "7.4.0"), ["CVE-2026-163694"]);
  assert.deepEqual(HITS("kilocode", "7.4.1"), []);
  assert.deepEqual(HITS("mcphub", "0.12.5"), []);
  assert.deepEqual(HITS("mcphub", "0.12.6"), ["CVE-2026-162657"]);
  assert.deepEqual(HITS("mcphub", "1.3.2"), []);
  assert.deepEqual(HITS("cua", "0.36.2"), ["CVE-2026-161349"]);
  assert.deepEqual(HITS("cua", "0.36.3"), []);
});

test("第 9 轮：JiuwenBox 无修复版本按受影响上限保守命中", () => {
  assert.deepEqual(HITS("jiuwenswarm", "0.2.11"), ["CVE-2026-162065"]);
  assert.deepEqual(HITS("jiuwenswarm", "0.0.1"), ["CVE-2026-162065"]);
  assert.deepEqual(HITS("jiuwenswarm", "0.2.12"), []);
});
