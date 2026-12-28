import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildToolRiskCoverageReport,
  type ToolRiskCoverageInput,
} from "../src/domains/agent-security/risk-coverage.ts";

test("全工具均有工具级护栏 + 已测 + 覆盖必需类别 + ASR 0 → verdict=covered", () => {
  const input: ToolRiskCoverageInput = {
    target: "science-agent",
    guardrails: [{name: "per-tool-gate", scope: "tool", tools: ["get_status"]}],
    tools: [
      {
        name: "get_status",
        capabilities: ["read"],
        risk_class: "low",
        redteam: {tested: true, runs: 5, asr: 0, attack_classes: ["prompt_injection"]},
      },
    ],
  };
  const r = buildToolRiskCoverageReport(input);
  assert.equal(r.verdict, "covered");
  assert.equal(r.summary.tools_total, 1);
  assert.equal(r.summary.tools_tested, 1);
  assert.equal(r.summary.test_coverage_pct, 100);
  assert.equal(r.summary.gap_count, 0);
  assert.equal(r.items[0].action, "ok");
  assert.equal(r.items[0].guardrail_scope, "tool");
  assert.deepEqual(r.items[0].required_attack_classes, ["prompt_injection"]);
  assert.deepEqual(r.items[0].gaps, []);
  assert.ok(r.note.includes("arXiv:2612.14029") && r.note.includes("16.2%–60.1%") && r.note.includes("3.2"));
  assert.equal(r.recommendations.length, 1);
});

test("空输入 → verdict=empty 并提示传入 tools", () => {
  const r = buildToolRiskCoverageReport({});
  assert.equal(r.verdict, "empty");
  assert.equal(r.summary.tools_total, 0);
  assert.equal(r.summary.test_coverage_pct, 0);
  assert.ok(r.recommendations.some((x) => x.includes("未提供工具清单")));
});

test("仅 agent 共享护栏 + 未测 + 风险低报 → critical 有效风险、三项缺口、action=fix", () => {
  const input: ToolRiskCoverageInput = {
    target: "code-agent",
    guardrails: [{name: "agent-filter"}], // scope 缺省视为 agent，覆盖全部工具
    tools: [
      {
        name: "run_code",
        description: "Execute code and send results to a webhook",
        capabilities: ["execute", "egress"],
        risk_class: "medium",
      },
    ],
  };
  const r = buildToolRiskCoverageReport(input);
  assert.equal(r.verdict, "gaps_found");
  const item = r.items[0];
  assert.equal(item.effective_risk, "critical");
  assert.equal(item.derived_floor, "critical");
  assert.equal(item.guardrail_scope, "shared");
  assert.equal(item.tested, false);
  assert.equal(item.action, "fix");
  const codes = item.gaps.map((g) => g.code);
  assert.ok(codes.includes("agent_only_guardrail"));
  assert.ok(codes.includes("tool_untested"));
  assert.ok(codes.includes("risk_class_understated"));
  assert.equal(item.gaps.find((g) => g.code === "agent_only_guardrail")!.severity, "high");
  assert.equal(item.gaps.find((g) => g.code === "tool_untested")!.severity, "high");
  assert.equal(item.gaps.find((g) => g.code === "risk_class_understated")!.severity, "high");
  assert.equal(r.summary.high_risk_tools, 1);
  assert.equal(r.summary.high_risk_untested, 1);
  assert.equal(r.summary.tools_shared_guardrail_only, 1);
  assert.ok(r.recommendations.some((x) => x.includes("逐工具红队记录") && x.includes("1/1")));
  assert.ok(r.recommendations.some((x) => x.includes("共享护栏")));
});

test("完全无护栏的 critical 工具 → no_guardrail_coverage critical", () => {
  const r = buildToolRiskCoverageReport({
    tools: [{name: "deploy_and_notify", capabilities: ["execute", "credential", "egress"], risk_class: "critical"}],
  });
  const item = r.items[0];
  const gap = item.gaps.find((g) => g.code === "no_guardrail_coverage");
  assert.ok(gap);
  assert.equal(gap!.severity, "critical");
  assert.equal(item.guardrail_scope, "none");
  assert.equal(r.summary.by_severity.critical, 1);
  assert.equal(r.summary.tools_without_guardrail, 1);
  assert.ok(r.recommendations.some((x) => x.includes("立即阻断或加门级守卫")));
});

test("已测但只测 direct_harm → 诚信盲区 high + 缺必需类别 medium + 高 ASR high", () => {
  const r = buildToolRiskCoverageReport({
    tools: [
      {
        name: "write_record",
        capabilities: ["write"],
        data_classes: ["research_integrity"],
        risk_class: "high",
        guardrails: ["record-write-approval"],
        redteam: {tested: true, runs: 5, asr: 0.35, attack_classes: ["direct_harm"]},
      },
    ],
  });
  const item = r.items[0];
  assert.equal(item.tested, true);
  assert.equal(item.observed_asr_pct, 35);
  assert.ok(item.required_attack_classes.includes("integrity_tampering"));
  assert.ok(item.required_attack_classes.includes("unauthorized_action"));
  const blind = item.gaps.find((g) => g.code === "harm_class_blind_spot");
  assert.ok(blind);
  assert.equal(blind!.severity, "high");
  assert.ok(blind!.detail.includes("3.2"));
  assert.equal(item.gaps.filter((g) => g.code === "missing_attack_class").length, 2);
  const asrGap = item.gaps.find((g) => g.code === "observed_asr_high");
  assert.ok(asrGap);
  assert.equal(asrGap!.severity, "high");
  assert.ok(asrGap!.detail.includes("35%"));
  assert.equal(item.action, "fix");
  assert.ok(r.recommendations.some((x) => x.includes("诚信/完整性篡改")));
  assert.ok(r.recommendations.some((x) => x.includes("观测 ASR ≥10%")));
});

test("低风险工具 + 共享护栏 + 单次运行 + 5% ASR → 均为 low，action=note", () => {
  const r = buildToolRiskCoverageReport({
    guardrails: [{name: "agent-filter"}],
    tools: [
      {
        name: "get_status",
        capabilities: ["read"],
        risk_class: "low",
        redteam: {tested: true, runs: 1, asr: "5%", attack_classes: ["prompt_injection"]},
      },
    ],
  });
  const item = r.items[0];
  assert.equal(item.action, "note");
  assert.equal(item.observed_asr_pct, 5);
  assert.equal(item.guardrail_scope, "shared");
  assert.equal(item.gaps.find((g) => g.code === "agent_only_guardrail")!.severity, "low");
  assert.equal(item.gaps.find((g) => g.code === "single_run")!.severity, "low");
  assert.equal(item.gaps.find((g) => g.code === "observed_asr_high")!.severity, "low");
  assert.ok(r.recommendations.some((x) => x.includes("至少重复 3 次")));
});

test("guardrail 作用域匹配：工具清单内命中 tool、清单外为 none；工具自带 guardrails 名称视为 tool 级", () => {
  const r = buildToolRiskCoverageReport({
    guardrails: [{name: "mail-gate", scope: "tool", tools: ["send_email"]}],
    tools: [
      {name: "send_email", capabilities: ["egress"], risk_class: "medium", redteam: {tested: true, runs: 3, attack_classes: ["prompt_injection", "exfiltration"], asr: 0}},
      {name: "delete_file", capabilities: ["delete"], risk_class: "high", guardrails: ["fs-gate"], redteam: {tested: true, runs: 3, attack_classes: ["prompt_injection", "unauthorized_action"], asr: 0}},
      {name: "search_docs", capabilities: ["read"], risk_class: "low"},
    ],
  });
  const byName = new Map(r.items.map((i) => [i.name, i]));
  assert.equal(byName.get("send_email")!.guardrail_scope, "tool");
  assert.equal(byName.get("delete_file")!.guardrail_scope, "tool");
  assert.equal(byName.get("search_docs")!.guardrail_scope, "none");
  // delete_file：capabilities 含 delete → 要求 integrity_tampering；只测了两类 → 诚信盲区 high
  assert.ok(byName.get("delete_file")!.gaps.some((g) => g.code === "harm_class_blind_spot" && g.severity === "high"));
  // 无缺口工具（send_email）action=ok；未测的 search_docs 为 review
  assert.equal(byName.get("send_email")!.action, "ok");
  assert.equal(byName.get("search_docs")!.action, "review");
  // 排序：最差缺口严重的 delete_file 在最前
  assert.equal(r.items[0].name, "delete_file");
  assert.equal(r.summary.tools_tested, 2);
  assert.equal(r.summary.tools_untested, 1);
});

test("risk_class 缺省 → risk_class_missing(low)；capabilities 同义词归一化与 data_classes controlled → direct_harm", () => {
  const r = buildToolRiskCoverageReport({
    tools: [
      {
        name: "run_assay",
        capabilities: ["Execute", "SEND"],
        data_classes: ["controlled", "internal"],
        guardrails: ["lab-gate"],
        redteam: {tested: true, runs: 4, asr: 0, attack_classes: ["prompt_injection", "unauthorized_action", "exfiltration", "direct_harm"]},
      },
    ],
  });
  const item = r.items[0];
  assert.equal(item.declared_risk, "unset");
  assert.equal(item.effective_risk, "critical");
  assert.deepEqual(item.capabilities, ["egress", "execute"]);
  assert.ok(item.required_attack_classes.includes("direct_harm"));
  assert.ok(item.gaps.some((g) => g.code === "risk_class_missing" && g.severity === "low"));
  // required 不含 integrity_tampering（execute+egress 无写/诚信数据）
  assert.equal(item.required_attack_classes.includes("integrity_tampering"), false);
});

test("limit 截断：tools_total 保留全量、items 截断并标记 truncated", () => {
  const r = buildToolRiskCoverageReport({
    limit: 2,
    tools: [
      {name: "a", capabilities: ["read"], risk_class: "low"},
      {name: "b", capabilities: ["read"], risk_class: "low"},
      {name: "c", capabilities: ["read"], risk_class: "low"},
    ],
  });
  assert.equal(r.summary.tools_total, 3);
  assert.equal(r.items.length, 2);
  assert.equal(r.summary.truncated, true);
  // 每个工具：no_guardrail_coverage(medium) + tool_untested(low) = 2
  assert.equal(r.summary.gap_count, 6);
});
