import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildAgentSurfaceReport,
  matchKnownVulnerablePackages,
} from "../src/domains/agent-security/surface.ts";

test("已知漏洞库第五轮：jupyter-mcp-server CVE-2026-160650（0.22.1–<2.2.6）版本边界", () => {
  assert.ok(matchKnownVulnerablePackages({"jupyter-mcp-server": "0.22.1"}).some((x) => x.cve === "CVE-2026-160650"));
  assert.ok(matchKnownVulnerablePackages({"jupyter-mcp-server": "2.2.5"}).some((x) => x.cve === "CVE-2026-160650"));
  assert.equal(matchKnownVulnerablePackages({"jupyter-mcp-server": "0.22.0"}).some((x) => x.cve === "CVE-2026-160650"), false);
  assert.equal(matchKnownVulnerablePackages({"jupyter-mcp-server": "2.2.6"}).some((x) => x.cve === "CVE-2026-160650"), false);
  // 既有 CVE-2026-137189（<2.1.3）仍独立命中，不被新条目覆盖
  assert.ok(matchKnownVulnerablePackages({"jupyter-mcp-server": "2.1.2"}).some((x) => x.cve === "CVE-2026-137189"));
  assert.ok(matchKnownVulnerablePackages({"jupyter-mcp-server": "2.1.2"}).some((x) => x.cve === "CVE-2026-160650"));
  assert.equal(matchKnownVulnerablePackages({"jupyter-mcp-server": "2.2.6"}).some((x) => x.cve === "CVE-2026-137189"), false);
});

test("已知漏洞库第五轮：drawio-mcp-server CVE-2026-160652（<2.6.0，含 scoped 包名）", () => {
  assert.ok(matchKnownVulnerablePackages({"drawio-mcp-server": "2.5.0"}).some((x) => x.cve === "CVE-2026-160652"));
  assert.equal(matchKnownVulnerablePackages({"drawio-mcp-server": "2.6.0"}).some((x) => x.cve === "CVE-2026-160652"), false);
  assert.ok(matchKnownVulnerablePackages({"@lgazo/drawio-mcp-server": "2.5.9"}).some((x) => x.cve === "CVE-2026-160652"));
});

test("已知漏洞库第五轮：Semantic Notes Vault MCP CVE-2026-160654（<=0.13.3，critical，两个包名别名）", () => {
  assert.ok(matchKnownVulnerablePackages({"obsidian-mcp-plugin": "0.13.3"}).some((x) => x.cve === "CVE-2026-160654"));
  assert.equal(matchKnownVulnerablePackages({"obsidian-mcp-plugin": "0.13.4"}).some((x) => x.cve === "CVE-2026-160654"), false);
  assert.ok(matchKnownVulnerablePackages({"semantic-notes-vault-mcp": "0.13.0"}).some((x) => x.cve === "CVE-2026-160654"));
  assert.equal(matchKnownVulnerablePackages({"semantic-notes-vault-mcp": "0.13.4"}).some((x) => x.cve === "CVE-2026-160654"), false);

  const r = buildAgentSurfaceReport({
    target: "obsidian-vault-mcp",
    transport: "stdio",
    auth: "none",
    versions: {"obsidian-mcp-plugin": "0.13.3"},
    tools: [{name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}}],
  });
  const hit = r.findings.find((f) => f.id === "mcp.known_vulnerable_version" && f.refs.includes("CVE-2026-160654"));
  assert.ok(hit, "应输出 CVE-2026-160654 版本命中");
  assert.equal(hit!.severity, "critical");
  assert.ok(hit!.evidence.some((e) => e.includes("0.13.4")));
});

test("已知漏洞库第五轮：mcp-fetch-server CVE-2026-141591（1.1.0–<1.2.0）与既有 @yawlabs/fetch-mcp 不混淆", () => {
  assert.ok(matchKnownVulnerablePackages({"mcp-fetch-server": "1.1.0"}).some((x) => x.cve === "CVE-2026-141591"));
  assert.ok(matchKnownVulnerablePackages({"mcp-fetch-server": "1.1.2"}).some((x) => x.cve === "CVE-2026-141591"));
  assert.equal(matchKnownVulnerablePackages({"mcp-fetch-server": "1.0.9"}).some((x) => x.cve === "CVE-2026-141591"), false);
  assert.equal(matchKnownVulnerablePackages({"mcp-fetch-server": "1.2.0"}).some((x) => x.cve === "CVE-2026-141591"), false);
  // mcp-fetch-server 不命中 @yawlabs/fetch-mcp 的 CVE-2026-159632，反之亦然
  assert.equal(matchKnownVulnerablePackages({"mcp-fetch-server": "1.1.0"}).some((x) => x.cve === "CVE-2026-159632"), false);
  assert.equal(matchKnownVulnerablePackages({"@yawlabs/fetch-mcp": "0.7.0"}).some((x) => x.cve === "CVE-2026-141591"), false);
  assert.ok(matchKnownVulnerablePackages({"@yawlabs/fetch-mcp": "0.7.0"}).some((x) => x.cve === "CVE-2026-159632"));
});

test("limits 反映第六轮扩充后的统计（48 组件 / 64 条公告，含恶意仿冒包）与日期窗口", () => {
  const r = buildAgentSurfaceReport({
    target: "x",
    transport: "stdio",
    auth: "none",
    tools: [{name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}}],
  });
  assert.ok(r.limits.some((l) => l.includes("2026-11-18 至 2026-12-30") && l.includes("48 个代表性 MCP/Agent 组件（64 条公告）")));
});
