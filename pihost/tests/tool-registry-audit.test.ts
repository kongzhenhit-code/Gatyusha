import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildToolRegistryReport,
  KNOWN_AGENT_ROLES,
  type ToolRegistryDefaultInput,
  type ToolRegistryToolInput,
} from "../src/domains/tools/registry-audit.ts";

const tool = (over: Partial<ToolRegistryToolInput> = {}): ToolRegistryToolInput => ({
  key: "audit_x",
  description: "只读：审计示例工具",
  schema: {type: "object", properties: {}},
  agents: ["mainagent", "planner", "worker", "pentest"],
  enabled: true,
  system: true,
  kind: "builtin",
  ...over,
});

const def = (over: Partial<ToolRegistryDefaultInput> = {}): ToolRegistryDefaultInput => ({
  key: "audit_x",
  description: "只读：审计示例工具",
  schema: {type: "object", properties: {}},
  agents: ["mainagent", "planner", "worker", "pentest"],
  ...over,
});

test("完全一致的注册表 → verdict=clean、全 ok、无建议", () => {
  const r = buildToolRegistryReport([tool()], [def()]);
  assert.equal(r.verdict, "clean");
  assert.equal(r.summary.tools_total, 1);
  assert.equal(r.summary.defaults_total, 1);
  assert.equal(r.summary.flagged, 0);
  assert.equal(r.summary.issues_total, 0);
  assert.equal(r.summary.clean, 1);
  assert.equal(r.items[0].action, "ok");
  assert.deepEqual(r.items[0].issue_codes, []);
  assert.deepEqual(r.recommendations, []);
  assert.ok(r.note.includes("LLM4Pentest SoK"));
  assert.ok(KNOWN_AGENT_ROLES.includes("counter_planner") && KNOWN_AGENT_ROLES.includes("auto"));
});

test("unexposed_tool：系统工具 agents 为空 → high/fix；自定义工具为空 → medium/review；enabled=false 仍按 agents 判断", () => {
  const r = buildToolRegistryReport(
    [
      tool({key: "sys_hidden", agents: []}),
      tool({key: "custom_hidden", system: false, kind: "http", agents: [], enabled: false}),
    ],
    [def({key: "sys_hidden", agents: []})],
  );
  assert.equal(r.verdict, "issues_found");
  const sys = r.items.find((i) => i.key === "sys_hidden")!;
  assert.equal(sys.action, "fix");
  assert.ok(sys.issues.some((i) => i.code === "unexposed_tool" && i.severity === "high"));
  const custom = r.items.find((i) => i.key === "custom_hidden")!;
  assert.equal(custom.action, "review");
  assert.ok(custom.issues.some((i) => i.code === "unexposed_tool" && i.severity === "medium"));
  assert.equal(r.summary.unexposed, 2);
  assert.ok(r.recommendations.some((x) => x.includes("agents 为空")));
});

test("missing_default 只针对系统工具；自定义工具无默认行不算问题", () => {
  const r = buildToolRegistryReport(
    [
      tool({key: "sys_no_default"}),
      tool({key: "custom_http", system: false, kind: "http", agents: ["worker"], schema: {type: "object", properties: {url: {type: "string"}}}}),
    ],
    [],
  );
  const sys = r.items.find((i) => i.key === "sys_no_default")!;
  assert.ok(sys.issues.some((i) => i.code === "missing_default" && i.severity === "high"));
  assert.equal(sys.action, "fix");
  const custom = r.items.find((i) => i.key === "custom_http")!;
  assert.ok(!custom.issue_codes.includes("missing_default"));
  assert.equal(custom.action, "ok");
  assert.equal(r.summary.missing_defaults, 1);
  assert.ok(r.recommendations.some((x) => x.includes("tool_defaults 行")));
});

test("漂移检测：agents 集合（忽略顺序）、schema 键序（忽略）、description（low）；真实差异才报", () => {
  const reordered = buildToolRegistryReport(
    [
      tool({
        key: "order_only",
        agents: ["pentest", "worker", "planner", "mainagent"],
        schema: {properties: {}, type: "object"},
      }),
    ],
    [def({key: "order_only"})],
  );
  assert.equal(reordered.verdict, "clean");

  const drifted = buildToolRegistryReport(
    [
      tool({
        key: "drift_all",
        agents: ["mainagent", "worker"],
        schema: {type: "object", properties: {limit: {type: "integer"}}},
        description: "改过的描述",
      }),
    ],
    [def({key: "drift_all"})],
  );
  const item = drifted.items[0];
  assert.equal(item.action, "fix");
  assert.ok(item.issues.some((i) => i.code === "agents_drift" && i.severity === "high"));
  assert.ok(item.issues.some((i) => i.code === "schema_drift" && i.severity === "medium"));
  assert.ok(item.issues.some((i) => i.code === "description_drift" && i.severity === "low"));
  assert.equal(drifted.summary.drift_tools, 1);
  assert.ok(item.issues.some((i) => i.code === "agents_drift" && i.detail.includes("mainagent") && i.detail.includes("pentest")));
});

test("角色/描述/schema 细节问题：未知角色、重复角色、空描述、非对象 schema", () => {
  const r = buildToolRegistryReport(
    [
      tool({
        key: "sloppy",
        agents: ["worker", "worker", "workers"],
        description: "   ",
        schema: ["not", "an", "object"] as unknown as Record<string, unknown>,
      }),
    ],
    [def({key: "sloppy", agents: ["worker", "workers"], description: ""})],
  );
  const item = r.items[0];
  assert.ok(item.issues.some((i) => i.code === "unknown_agent_role" && i.severity === "medium" && i.detail.includes("workers")));
  assert.ok(item.issues.some((i) => i.code === "duplicate_agent_role" && i.severity === "low"));
  assert.ok(item.issues.some((i) => i.code === "empty_description" && i.severity === "low"));
  assert.ok(item.issues.some((i) => i.code === "invalid_schema" && i.severity === "low"));
  assert.deepEqual(item.agents, ["worker", "workers"], "agents 输出去重后角色");
  assert.equal(r.by_code.unknown_agent_role, 1);
  assert.equal(r.by_code.duplicate_agent_role, 1);
  assert.ok(r.recommendations.some((x) => x.includes("未知角色")));
  assert.ok(r.recommendations.some((x) => x.includes("description")));
  assert.ok(r.recommendations.some((x) => x.includes("JSON 对象")));
});

test("orphan_default：默认表有 key 但 tools 无对应行 → 计入 issues 与建议，且 reset 会重新插入", () => {
  const r = buildToolRegistryReport([tool()], [def(), def({key: "ghost_tool", agents: ["worker"]})]);
  assert.equal(r.verdict, "issues_found");
  assert.deepEqual(r.orphan_defaults, ["ghost_tool"]);
  assert.equal(r.summary.orphan_defaults, 1);
  assert.equal(r.summary.issues_total, 1);
  assert.equal(r.summary.low, 1);
  assert.equal(r.by_code.orphan_default, 1);
  assert.ok(r.recommendations.some((x) => x.includes("ghost_tool") && x.includes("reset()")));
  assert.equal(r.items.length, 1);
  assert.equal(r.items[0].action, "ok");
});

test("排序：fix→review→note→ok，同级按严重权重与问题数、再按 key；截断记录 truncated_items", () => {
  const tools: ToolRegistryToolInput[] = [
    tool({key: "z_ok"}),
    tool({key: "n_note", description: ""}),
    tool({key: "m_review", agents: ["mainagent", "plannner"]}),
    tool({key: "b_fix", agents: []}),
    tool({key: "a_fix", agents: [], description: ""}),
  ];
  const defaults: ToolRegistryDefaultInput[] = [
    def({key: "z_ok"}),
    def({key: "n_note", description: "只读：审计示例工具"}),
    def({key: "m_review", agents: ["mainagent", "plannner"]}),
    def({key: "b_fix", agents: []}),
    def({key: "a_fix", agents: []}),
  ];
  const r = buildToolRegistryReport(tools, defaults);
  assert.deepEqual(r.items.map((i) => i.key), ["a_fix", "b_fix", "m_review", "n_note", "z_ok"]);
  assert.deepEqual(r.items.map((i) => i.action), ["fix", "fix", "review", "note", "ok"]);

  const limited = buildToolRegistryReport(tools, defaults, 2);
  assert.equal(limited.items.length, 2);
  assert.equal(limited.truncated_items, 3);
  assert.equal(limited.summary.flagged, 4);
});

test("空输入 → verdict=empty 且不报错；自定义工具正常参与审计且输入不被修改", () => {
  const empty = buildToolRegistryReport([], []);
  assert.equal(empty.verdict, "empty");
  assert.equal(empty.summary.tools_total, 0);
  assert.ok(empty.note.includes("tools 为空"));

  const agents = ["worker", "worker"];
  const t = tool({key: "custom_cmd", system: false, kind: "command", agents, schema: {type: "object", properties: {}}});
  const snapshot = JSON.stringify(t);
  const r = buildToolRegistryReport([t], []);
  assert.equal(r.verdict, "issues_found");
  assert.ok(r.items[0].issue_codes.includes("duplicate_agent_role"));
  assert.equal(JSON.stringify(t), snapshot, "输入不被修改");
  assert.equal(r.summary.tools_total, 1);
  assert.equal(r.summary.clean, 0);
});
