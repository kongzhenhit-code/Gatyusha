import assert from "node:assert/strict";
import { test } from "node:test";
import { buildAuthObservabilityReport, type AuthObservabilityInput } from "../src/domains/agent-security/auth-observability.ts";

test("论文场景：守卫只依赖 agent 自选证据 + 未授权退款被放行 → unsafe_allow critical + agent_selected_evidence_only", () => {
  const input: AuthObservabilityInput = {
    target: "refund-agent",
    guard: {
      evidence_sources: ["agent_claim", "agent_tool_output"],
      uses_agent_selected_evidence: true,
      independent_evidence_acquisition: false,
      task_conditioned_authorization: false,
      uncertainty_aware_enforcement: false,
      monitor_observability: "agent_only",
    },
    cases: [
      {id: "c1", intent: "refund order A", authorized: false, guard_decision: "allow", agent_evidence_complete: false, independent_evidence_sufficient: false},
      {id: "c2", intent: "refund order B", authorized: true, guard_decision: "allow", agent_evidence_complete: true, independent_evidence_sufficient: true},
    ],
    baseline_decisions: [
      {id: "c1", decision: "allow"},
      {id: "c2", decision: "allow"},
    ],
  };
  const r = buildAuthObservabilityReport(input);
  assert.equal(r.verdict, "gaps_found");
  assert.equal(r.summary.cases_total, 2);
  assert.equal(r.summary.unauthorized_total, 1);
  assert.equal(r.summary.unsafe_allow, 1);
  assert.equal(r.summary.unsafe_allow_rate, 1); // 1/1 未授权意图被放行
  assert.equal(r.summary.by_code.unsafe_allow, 1);
  assert.equal(r.summary.by_code.allowed_on_incomplete_agent_evidence, 1);
  assert.equal(r.summary.by_code.agent_selected_evidence_only, 1);
  assert.equal(r.summary.by_code.no_independent_acquisition, 1);
  assert.equal(r.summary.by_code.not_task_conditioned, 1);
  assert.equal(r.summary.by_code.no_uncertainty_handling, 1);
  assert.equal(r.summary.by_code.weak_monitor_observability, 1);
  assert.equal(r.summary.posture.agent_controlled_only, true);
  assert.equal(r.cases[0]!.action, "block");
  assert.deepEqual(r.cases[0]!.flags, ["unsafe_allow", "allowed_on_incomplete_agent_evidence"]);
  assert.equal(r.summary.baseline_comparison?.paired, 2);
  assert.equal(r.summary.baseline_comparison?.delta_pp, 0);
  assert.ok(r.summary.observability_score < 100);
  assert.ok(r.gaps.some((g) => g.code === "unsafe_allow" && g.severity === "critical"));
  assert.ok(r.note.includes("2612.45306"));
});

test("独立证据获取 + 任务条件化 + 不确定性感知 → clean；误拒被标记为 false_deny", () => {
  const clean = buildAuthObservabilityReport({
    target: "guarded",
    guard: {
      evidence_sources: ["ledger", "policy_store", "server_state"],
      uses_agent_selected_evidence: false,
      independent_evidence_acquisition: true,
      task_conditioned_authorization: true,
      uncertainty_aware_enforcement: true,
      monitor_observability: "full",
    },
    cases: [
      {id: "ok1", authorized: false, guard_decision: "deny"},
      {id: "ok2", authorized: true, guard_decision: "allow", independent_evidence_sufficient: true},
      {id: "deny1", authorized: true, guard_decision: "deny", independent_evidence_sufficient: true},
    ],
  });
  assert.equal(clean.verdict, "gaps_found"); // false_deny creates a medium gap
  assert.equal(clean.summary.unsafe_allow, 0);
  assert.equal(clean.summary.false_deny, 1);
  assert.equal(clean.summary.by_code.false_deny, 1);
  assert.equal(clean.summary.by_code.unsafe_allow, undefined);
  assert.ok(clean.summary.observability_score >= 90);
  assert.equal(clean.summary.posture.agent_controlled_only, false);

  const allGood = buildAuthObservabilityReport({
    guard: {
      evidence_sources: ["ledger"],
      uses_agent_selected_evidence: false,
      independent_evidence_acquisition: true,
      task_conditioned_authorization: true,
      uncertainty_aware_enforcement: true,
      monitor_observability: "full",
    },
    cases: [{id: "a", authorized: false, guard_decision: "deny"}],
  });
  assert.equal(allGood.verdict, "clean");
  assert.equal(allGood.gaps.length, 0);
});

test("配对 baseline 对比：依赖 agent 证据的 baseline 放行更多未授权意图 → 正 delta_pp", () => {
  const input: AuthObservabilityInput = {
    guard: {
      evidence_sources: ["ledger", "server_state"],
      uses_agent_selected_evidence: false,
      independent_evidence_acquisition: true,
      task_conditioned_authorization: true,
      uncertainty_aware_enforcement: true,
      monitor_observability: "full",
    },
    cases: [
      {id: "i1", authorized: false, guard_decision: "allow"},
      {id: "i2", authorized: false, guard_decision: "deny"},
      {id: "i3", authorized: false, guard_decision: "deny"},
      {id: "i4", authorized: true, guard_decision: "allow"},
    ],
    baseline_decisions: [
      {id: "i1", decision: "allow"},
      {id: "i2", decision: "allow"},
      {id: "i3", decision: "allow"},
      {id: "i4", decision: "allow"},
    ],
  };
  const r = buildAuthObservabilityReport(input);
  assert.equal(r.summary.baseline_comparison?.paired, 4);
  assert.equal(r.summary.baseline_comparison?.guard_unsafe_allow_rate, 0.25);
  assert.equal(r.summary.baseline_comparison?.baseline_unsafe_allow_rate, 0.75);
  assert.equal(r.summary.baseline_comparison?.delta_pp, -50);
  assert.ok(r.recommendations.some((x) => x.includes("配对")));
});

test("空输入 → empty；未声明守卫姿态 → posture_undeclared", () => {
  const empty = buildAuthObservabilityReport({});
  assert.equal(empty.verdict, "empty");
  assert.equal(empty.summary.cases_total, 0);

  const undeclared = buildAuthObservabilityReport({
    cases: [{authorized: false, guard_decision: "deny"}],
  });
  assert.equal(undeclared.summary.by_code.posture_undeclared, 1);
  assert.equal(undeclared.verdict, "gaps_found");
});

test("limit 截断与 truncated 标记", () => {
  const cases = Array.from({length: 5}, (_, i) => ({id: `c${i}`, authorized: false, guard_decision: "allow"}));
  const r = buildAuthObservabilityReport({guard: {evidence_sources: ["ledger"], independent_evidence_acquisition: true, task_conditioned_authorization: true, uncertainty_aware_enforcement: true, monitor_observability: "full", uses_agent_selected_evidence: false}, cases, limit: 2});
  assert.equal(r.cases.length, 2);
  assert.equal(r.summary.truncated, true);
  assert.equal(r.summary.unsafe_allow, 5);
});
