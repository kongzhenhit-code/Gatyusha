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
  assert.ok(limit.includes("2026-11-18 至 2026-12-29"));
  assert.ok(limit.includes("36 个代表性 MCP/Agent 组件（42 条公告）"), limit);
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

test("第三轮扩充：docker-mcp-gateway ×2、jupyter-mcp-server、mcp-shell-server、frontmcp ×2、circleci 95856/95855、healthomics、sylius、future-agi、ui-tars 版本边界", () => {
  // Docker MCP Gateway：容器模式无认证（>=0.25.0 <0.43.1）与镜像签名默认关闭（>=0.4.1 <0.43.1）
  assert.equal(matchKnownVulnerablePackages({"docker-mcp-gateway": "0.24.9"}).some((x) => x.cve === "CVE-2026-76092"), false);
  assert.ok(matchKnownVulnerablePackages({"docker-mcp-gateway": "0.25.0"}).some((x) => x.cve === "CVE-2026-76092"));
  assert.equal(matchKnownVulnerablePackages({"docker-mcp-gateway": "0.30.0"}).some((x) => x.cve === "CVE-2026-76094"), true);
  const gwFix = matchKnownVulnerablePackages({"docker-mcp-gateway": "0.43.1"});
  assert.equal(gwFix.some((x) => x.cve === "CVE-2026-76092"), false);
  assert.equal(gwFix.some((x) => x.cve === "CVE-2026-76094"), false);

  // Jupyter MCP Server：Host 头伪造绕过（<2.1.3）
  assert.ok(matchKnownVulnerablePackages({"jupyter-mcp-server": "2.1.2"}).some((x) => x.cve === "CVE-2026-137189"));
  assert.equal(matchKnownVulnerablePackages({"jupyter-mcp-server": "2.1.3"}).some((x) => x.cve === "CVE-2026-137189"), false);

  // mcp-shell-server：git -c 白名单绕过（<1.1.2）
  assert.ok(matchKnownVulnerablePackages({"mcp-shell-server": "1.1.1"}).some((x) => x.cve === "CVE-2026-85735"));
  assert.equal(matchKnownVulnerablePackages({"mcp-shell-server": "1.1.2"}).some((x) => x.cve === "CVE-2026-85735"), false);

  // FrontMCP：iss 自证 + aud 未校验（<1.5.4），两个受影响包各自命中
  assert.ok(matchKnownVulnerablePackages({"@frontmcp/auth": "1.4.0"}).some((x) => x.cve === "CVE-2026-67532"));
  assert.ok(matchKnownVulnerablePackages({"@frontmcp/sdk": "1.4.0"}).some((x) => x.cve === "CVE-2026-67532"));
  assert.equal(matchKnownVulnerablePackages({"@frontmcp/auth": "1.5.4"}).some((x) => x.cve === "CVE-2026-67532"), false);

  // CircleCI MCP：95856 固定 0.16.1、95855 固定 0.17.0（与已有 95857/95858 独立区间）
  const ci015 = matchKnownVulnerablePackages({"mcp-server-circleci": "0.15.9"});
  assert.ok(ci015.some((x) => x.cve === "CVE-2026-95856"));
  assert.ok(ci015.some((x) => x.cve === "CVE-2026-95855"));
  const ci016 = matchKnownVulnerablePackages({"mcp-server-circleci": "0.16.1"});
  assert.equal(ci016.some((x) => x.cve === "CVE-2026-95856"), false);
  assert.equal(ci016.some((x) => x.cve === "CVE-2026-95855"), true);
  assert.equal(matchKnownVulnerablePackages({"mcp-server-circleci": "0.17.0"}).some((x) => x.cve === "CVE-2026-95855"), false);

  // AWS HealthOmics MCP Server（>=0.0.9 <0.1.10）
  assert.equal(matchKnownVulnerablePackages({"aws-healthomics-mcp-server": "0.0.8"}).some((x) => x.cve === "CVE-2026-142134"), false);
  assert.ok(matchKnownVulnerablePackages({"aws-healthomics-mcp-server": "0.0.9"}).some((x) => x.cve === "CVE-2026-142134"));
  assert.equal(matchKnownVulnerablePackages({"aws-healthomics-mcp-server": "0.1.10"}).some((x) => x.cve === "CVE-2026-142134"), false);

  // Sylius 插件（<0.2.2）、Future AGI（<1.64.0）
  assert.ok(matchKnownVulnerablePackages({"sylius/admin-mcp-server-plugin": "0.2.1"}).some((x) => x.cve === "CVE-2026-151212"));
  assert.equal(matchKnownVulnerablePackages({"sylius/admin-mcp-server-plugin": "0.2.2"}).some((x) => x.cve === "CVE-2026-151212"), false);
  assert.ok(matchKnownVulnerablePackages({"future-agi": "1.63.0"}).some((x) => x.cve === "CVE-2026-160107"));
  assert.equal(matchKnownVulnerablePackages({"future-agi": "1.64.0"}).some((x) => x.cve === "CVE-2026-160107"), false);

  // UI-TARS @agent-infra/mcp-http-server：版本号停在 1.2.4，只能按 <=1.2.4 命中并在建议中说明 commit 边界
  assert.ok(matchKnownVulnerablePackages({"@agent-infra/mcp-http-server": "1.2.4"}).some((x) => x.cve === "CVE-2026-81735"));
  assert.equal(matchKnownVulnerablePackages({"@agent-infra/mcp-http-server": "1.2.5"}).some((x) => x.cve === "CVE-2026-81735"), false);

  // 报告级：critical 映射与修复建议
  const r = buildAgentSurfaceReport({
    target: "gateway",
    transport: "http",
    auth: "none",
    versions: {"docker-mcp-gateway": "0.30.0", "jupyter-mcp-server": "2.1.0", "mcp-shell-server": "1.1.0"},
    tools: [{name: "get_status", description: "Returns server status", annotations: {readOnlyHint: true}}],
  });
  const vulns = r.findings.filter((f) => f.id === "mcp.known_vulnerable_version");
  // docker-mcp-gateway 0.30.0 ×2 + jupyter-mcp-server 2.1.0 ×2（CVE-2026-137189 与第五轮 CVE-2026-160650）+ mcp-shell-server 1.1.0 ×1
  assert.equal(vulns.length, 5);
  assert.ok(vulns.some((v) => v.refs.includes("CVE-2026-160650") && v.severity === "high"));
  assert.ok(vulns.filter((v) => v.refs.includes("CVE-2026-76092") || v.refs.includes("CVE-2026-137189")).every((v) => v.severity === "critical"));
  assert.ok(vulns.some((v) => v.refs.includes("CVE-2026-81735") === false && v.refs.includes("CVE-2026-76094") && v.severity === "high"));
});

test("第四轮：@agent-infra/mcp-server-filesystem CVE-2026-150238（<=1.2.29，无修复版本，字节 UI-TARS 归档仓库）", () => {
  assert.ok(matchKnownVulnerablePackages({"@agent-infra/mcp-server-filesystem": "1.2.29"}).some((x) => x.cve === "CVE-2026-150238"));
  assert.ok(matchKnownVulnerablePackages({"@agent-infra/mcp-server-filesystem": "1.0.0"}).some((x) => x.cve === "CVE-2026-150238"));
  assert.equal(matchKnownVulnerablePackages({"@agent-infra/mcp-server-filesystem": "1.2.30"}).some((x) => x.cve === "CVE-2026-150238"), false);
  // 仅 filesystem 受影响：commands server 不应被误报 150238
  assert.equal(matchKnownVulnerablePackages({"@agent-infra/mcp-server-commands": "1.2.29"}).some((x) => x.cve === "CVE-2026-150238"), false);
  const r = buildAgentSurfaceReport({
    target: "fs-mcp",
    transport: "stdio",
    versions: {"@agent-infra/mcp-server-filesystem": "1.2.29"},
    tools: [{name: "read_file", description: "Read a file within allowed directories", annotations: {readOnlyHint: true}}],
  });
  const f = r.findings.find((x) => x.id === "mcp.known_vulnerable_version");
  assert.ok(f);
  assert.ok(f!.refs.includes("CVE-2026-150238"));
  assert.equal(f!.severity, "high");
  assert.ok(f!.evidence.join(" ").includes("startsWith") && f!.evidence.join(" ").includes("兄弟目录"));
});
