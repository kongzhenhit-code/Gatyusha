import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildMcpProbePlan,
  computeToolsBaselineHash,
  toolsListDrift,
  type ProbePlanInput,
} from "../src/domains/agent-security/probe-plan.ts";

const tools = [
  { name: "list_orders", description: "List orders for the current user", input_schema: { type: "object", properties: { limit: { type: "number" } } }, annotations: { readOnlyHint: true } },
  { name: "get_order", description: "Get one order by id", input_schema: { type: "object", properties: { id: { type: "string" } } }, annotations: { readOnlyHint: true } },
  { name: "delete_order", description: "Delete an order", annotations: { readOnlyHint: false, destructiveHint: true } },
  { name: "frobnicate", description: "Internal helper" },
];

const base = (over: Partial<ProbePlanInput> = {}): ProbePlanInput => ({
  target: "orders-mcp",
  kind: "mcp_server",
  transport: "streamable-http",
  base_url: "http://127.0.0.1:8000/",
  auth: "api_key",
  tools,
  ...over,
});

test("规范化基线哈希：与工具顺序无关，描述/Schema/注解变化会改变哈希", () => {
  const h1 = computeToolsBaselineHash(tools);
  const h2 = computeToolsBaselineHash([...tools].reverse());
  assert.equal(h1, h2);
  assert.match(h1, /^[0-9a-f]{64}$/);
  const modified = tools.map((t) => (t.name === "list_orders" ? { ...t, description: t.description + " (v2)" } : t));
  assert.notEqual(computeToolsBaselineHash(modified), h1);
  const report = buildMcpProbePlan(base());
  assert.equal(report.baseline.canonical_hash, h1);
  assert.equal(report.baseline.tool_fingerprints.length, 4);
});

test("读写分类与安全边界：只读工具进入探测计划，写/未知工具被阻断且不生成探针", () => {
  const r = buildMcpProbePlan(base());
  assert.equal(r.baseline.read_only_count, 2);
  assert.equal(r.baseline.mutating_count, 1);
  assert.equal(r.baseline.unknown_count, 1);
  assert.deepEqual(r.safety.blocked_mutating_tools, ["delete_order"]);
  assert.deepEqual(r.safety.blocked_unknown_tools, ["frobnicate"]);
  assert.equal(r.safety.read_only_only, true);
  assert.deepEqual(r.probes.map((p) => p.id), [
    "probe.baseline_tools_list",
    "probe.readonly_tool:list_orders",
    "probe.readonly_tool:get_order",
  ]);
  assert.equal(r.probes.some((p) => (p.tool ?? "").includes("delete_order") || (p.tool ?? "").includes("frobnicate")), false);
  assert.ok(r.safety.notes.some((n) => n.includes("不生成任何写")));
  assert.ok(r.recommendations.some((x) => x.includes("delete_order")));
  assert.ok(r.recommendations.some((x) => x.includes("frobnicate")));
});

test("远程传输生成认证对照矩阵：无凭据 vs 带凭据 tools/list 与 /health", () => {
  const r = buildMcpProbePlan(base());
  assert.deepEqual(r.auth_matrix.map((a) => a.id), [
    "auth.tools_list_no_auth",
    "auth.tools_list_with_auth",
    "auth.health_no_auth",
    "auth.health_with_auth",
  ]);
  const noAuth = r.auth_matrix.find((a) => a.id === "auth.tools_list_no_auth")!;
  assert.equal(noAuth.auth_mode, "none");
  assert.equal(noAuth.method, "POST");
  assert.equal(noAuth.path, "/mcp");
  assert.ok(noAuth.body?.includes("tools/list"));
  assert.equal(noAuth.read_only, true);
  assert.ok(r.auth_matrix.every((a) => a.read_only === true));
  assert.ok(r.safety.max_requests <= 30 && r.safety.max_requests >= 2);
});

test("stdio 传输：不生成认证矩阵，改为 stdio 启动参数检查", () => {
  const r = buildMcpProbePlan(base({
    transport: "stdio",
    base_url: "",
    tools: [
      { name: "list_orders", description: "List orders", annotations: { readOnlyHint: true } },
      { name: "get_order", description: "Get order", annotations: { readOnlyHint: true } },
    ],
  }));
  assert.deepEqual(r.auth_matrix, []);
  assert.ok(r.probes.some((p) => p.id === "probe.stdio_inspection" && p.kind === "stdio_inspection"));
  assert.ok(r.probes.some((p) => p.steps.some((s) => s.includes("--allow-write"))));
  assert.ok(r.recommendations.some((x) => x.includes("保存 tools/list 基线哈希")));
});

test("漂移检测：基线数组 → 新增/移除/修改工具；基线仅哈希 → 只报哈希不一致", () => {
  const baseline = [...tools, { name: "old_tool", description: "Legacy read tool", annotations: { readOnlyHint: true } }];
  const current = tools.map((t) => (t.name === "get_order" ? { ...t, input_schema: { type: "object", properties: { id: { type: "string" }, verbose: { type: "boolean" } } } } : t))
    .concat([{ name: "search_orders", description: "Search orders", annotations: { readOnlyHint: true } }]);
  const r = buildMcpProbePlan(base({ tools: current, baseline }));
  assert.ok(r.drift);
  assert.equal(r.drift!.changed, true);
  assert.deepEqual(r.drift!.added, ["search_orders"]);
  assert.deepEqual(r.drift!.removed, ["old_tool"]);
  assert.deepEqual(r.drift!.modified, ["get_order"]);
  assert.ok(r.recommendations.some((x) => x.includes("相对基线发生变化")));

  const same = buildMcpProbePlan(base({ tools: baseline, baseline: tools }));
  assert.ok(same.drift!.changed);

  const sameOrder = buildMcpProbePlan(base({ tools: [...tools].reverse(), baseline: tools }));
  assert.equal(sameOrder.drift!.changed, false);
  assert.deepEqual(sameOrder.drift!.added, []);

  const hashOnly = buildMcpProbePlan(base({ baseline: { hash: "deadbeef" } }));
  assert.equal(hashOnly.drift!.changed, true);
  assert.equal(hashOnly.drift!.baseline_hash, "deadbeef");
  assert.deepEqual(hashOnly.drift!.added, []);
  const sameHash = buildMcpProbePlan(base({ baseline: { hash: computeToolsBaselineHash(tools) } }));
  assert.equal(sameHash.drift!.changed, false);
});

test("认证建议按 auth 观测值生成；agent_platform 提示工具策略一致性核对", () => {
  const none = buildMcpProbePlan(base({ auth: "none", kind: "agent_platform" }));
  assert.ok(none.recommendations.some((x) => x.includes("auth=none")));
  assert.ok(none.recommendations.some((x) => x.includes("Google Agent Mesh")));
  const key = buildMcpProbePlan(base({ auth: "api_key" }));
  assert.ok(key.recommendations.some((x) => x.includes("认证对照")));
});

test("工具上限 200、探测项上限 20、helpers 漂移检测", () => {
  const many = Array.from({ length: 230 }, (_, i) => ({ name: `list_item_${i}`, description: "list", annotations: { readOnlyHint: true } }));
  const r = buildMcpProbePlan(base({ tools: many }));
  assert.equal(r.baseline.tools_count, 200);
  assert.ok(r.probes.length <= 20);
  const d = toolsListDrift(tools, tools.map((t) => (t.name === "list_orders" ? { ...t, annotations: { readOnlyHint: false } } : t)));
  assert.equal(d.changed, true);
  assert.deepEqual(d.modified, ["list_orders"]);
  assert.ok(r.limits.length >= 3);
});
