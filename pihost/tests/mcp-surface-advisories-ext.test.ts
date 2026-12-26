import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildAgentSurfaceReport,
  matchKnownVulnerablePackages,
} from "../src/domains/agent-security/surface.ts";

test("已知漏洞库扩充：joinly / mcp-workspace / mcp-server-kubernetes / mongodb-mcp-server / mempalace 版本边界", () => {
  assert.ok(matchKnownVulnerablePackages({joinly: "0.3.2"}).some((x) => x.cve === "CVE-2026-142487"));
  assert.ok(matchKnownVulnerablePackages({joinly: "0.5.3"}).some((x) => x.cve === "CVE-2026-142487"));
  assert.equal(matchKnownVulnerablePackages({joinly: "0.3.1"}).some((x) => x.cve === "CVE-2026-142487"), false);
  assert.equal(matchKnownVulnerablePackages({joinly: "0.5.4"}).some((x) => x.cve === "CVE-2026-142487"), false);

  assert.ok(matchKnownVulnerablePackages({"mcp-workspace": "0.1.12"}).some((x) => x.cve === "CVE-2026-158812"));
  assert.equal(matchKnownVulnerablePackages({"mcp-workspace": "0.1.13"}).some((x) => x.cve === "CVE-2026-158812"), false);

  assert.ok(matchKnownVulnerablePackages({"@flux159/mcp-server-kubernetes": "4.1.9"}).some((x) => x.cve === "CVE-2026-134817"));
  assert.equal(matchKnownVulnerablePackages({"@flux159/mcp-server-kubernetes": "4.2.0"}).some((x) => x.cve === "CVE-2026-134817"), false);

  assert.ok(matchKnownVulnerablePackages({"mongodb-mcp-server": "3.5.1"}).some((x) => x.cve === "CVE-2026-159017"));
  assert.equal(matchKnownVulnerablePackages({"mongodb-mcp-server": "3.6.0"}).some((x) => x.cve === "CVE-2026-159017"), false);

  assert.ok(matchKnownVulnerablePackages({mempalace: "3.12.0"}).some((x) => x.cve === "CVE-2026-155676"));
  assert.equal(matchKnownVulnerablePackages({mempalace: "3.13.0"}).some((x) => x.cve === "CVE-2026-155676"), false);
});

test("版本命中输出修复建议与告警级别；修复版本不产生发现", () => {
  const r = buildAgentSurfaceReport({
    target: "workspace-mcp",
    transport: "stdio",
    auth: "none",
    versions: {
      "mcp-workspace": "0.1.12",
      "mongodb-mcp-server": "3.5.1",
    },
    tools: [{name: "read_file", description: "Read a file in the project workspace", annotations: {readOnlyHint: true}}],
  });
  const vulns = r.findings.filter((f) => f.id === "mcp.known_vulnerable_version");
  assert.equal(vulns.length, 2);
  assert.ok(vulns.some((v) => v.refs.includes("CVE-2026-158812") && v.evidence.some((e) => e.includes("0.1.13"))));
  assert.ok(vulns.some((v) => v.refs.includes("CVE-2026-159017") && v.evidence.some((e) => e.includes("3.6.0"))));
  assert.ok(vulns.every((v) => v.severity === "high"));

  const fixed = buildAgentSurfaceReport({
    target: "workspace-mcp",
    transport: "stdio",
    auth: "none",
    versions: {"mcp-workspace": "0.1.13", "mongodb-mcp-server": "3.6.0"},
    tools: [{name: "read_file", description: "Read a file in the project workspace", annotations: {readOnlyHint: true}}],
  });
  assert.equal(fixed.findings.filter((f) => f.id === "mcp.known_vulnerable_version").length, 0);
});

test("限制说明反映扩充后的组件/公告数量与日期范围", () => {
  const r = buildAgentSurfaceReport({
    target: "x",
    transport: "stdio",
    auth: "none",
    tools: [{name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}}],
  });
  const limit = r.limits.find((l) => l.includes("条公告"))!;
  assert.ok(limit.includes("2026-11-18 至 2026-12-26"));
  assert.ok(limit.includes("21 个代表性 MCP/Agent 组件（23 条公告）"), limit);
});

test("第二轮扩充：quarkus-mcp-server-http/core（无修复版本仍告警）、argocd-mcp、mcp-remote ×2、litellm 版本边界", () => {
  // 无修复版本：任意已知版本都命中；修复后版本不命中
  assert.ok(matchKnownVulnerablePackages({"quarkus-mcp-server-http": "3.0.0"}).some((x) => x.cve === "CVE-2026-157950"));
  assert.ok(matchKnownVulnerablePackages({"quarkus-mcp-server-core": "2.1.1"}).some((x) => x.cve === "CVE-2026-157949"));

  assert.ok(matchKnownVulnerablePackages({"argocd-mcp": "0.8.0"}).some((x) => x.cve === "CVE-2026-82456"));
  assert.equal(matchKnownVulnerablePackages({"argocd-mcp": "0.9.0"}).some((x) => x.cve === "CVE-2026-82456"), false);

  assert.equal(matchKnownVulnerablePackages({"mcp-remote": "0.1.31"}).some((x) => x.cve === "CVE-2026-51995"), false);
  const remote32 = matchKnownVulnerablePackages({"mcp-remote": "0.1.32"});
  assert.ok(remote32.some((x) => x.cve === "CVE-2026-51995"));
  assert.ok(remote32.some((x) => x.cve === "CVE-2026-52001"));
  assert.ok(matchKnownVulnerablePackages({"mcp-remote": "0.1.18"}).some((x) => x.cve === "CVE-2026-52001"));
  assert.equal(matchKnownVulnerablePackages({"mcp-remote": "0.1.38"}).some((x) => x.cve === "CVE-2026-52001"), true);
  assert.equal(matchKnownVulnerablePackages({"mcp-remote": "0.1.39"}).some((x) => x.cve === "CVE-2026-52001"), false);

  assert.ok(matchKnownVulnerablePackages({litellm: "1.100.0"}).some((x) => x.cve === "CVE-2026-89032"));
  assert.equal(matchKnownVulnerablePackages({litellm: "1.101.0"}).some((x) => x.cve === "CVE-2026-89032"), false);

  // 命中报告包含修复建议与 CVE 引用
  const r = buildAgentSurfaceReport({
    target: "gateway",
    transport: "stdio",
    auth: "none",
    versions: {"quarkus-mcp-server-http": "2.1.1", "argocd-mcp": "0.8.0"},
    tools: [{name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}}],
  });
  const vulns = r.findings.filter((f) => f.id === "mcp.known_vulnerable_version");
  assert.equal(vulns.length, 2);
  assert.ok(vulns.some((v) => v.refs.includes("CVE-2026-157950") && v.evidence.some((e) => e.includes("无修复版本"))));
  assert.ok(vulns.some((v) => v.refs.includes("CVE-2026-82456") && v.evidence.some((e) => e.includes("0.9.0"))));
});
