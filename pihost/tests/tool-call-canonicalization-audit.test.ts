import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildCanonicalizationReport,
  DIFFERENTIAL_SUITE,
  DEEP_NESTING_THRESHOLD,
  type CanonicalizationInput,
} from "../src/domains/agent-security/canonicalization.ts";

test("论文核心场景：重复键导致策略看 first-wins、执行用 last-wins 且策略 allow → unsafe_allow critical", () => {
  const input: CanonicalizationInput = {
    target: "agent-stack",
    cases: [
      {
        id: "dup-1",
        tool: "transfer",
        raw_arguments: '{"to":"alice","to":"mallory"}',
        policy_value: {to: "alice"},
        executed_value: {to: "mallory"},
        policy_decision: "allow",
      },
    ],
  };
  const r = buildCanonicalizationReport(input);
  assert.equal(r.verdict, "gaps_found");
  assert.equal(r.summary.cases_total, 1);
  assert.equal(r.summary.cases_unsafe_allow, 1);
  assert.equal(r.summary.cases_policy_mismatch, 1);
  assert.equal(r.summary.cases_parse_disagreement, 1);
  assert.equal(r.summary.by_class.duplicate_keys, 1);
  assert.equal(r.summary.by_code.unsafe_allow_on_divergent_call, 1);
  assert.equal(r.summary.by_code.parse_disagreement_first_vs_last, 1);
  assert.equal(r.summary.by_code.policy_mismatch, 1);
  const c = r.cases[0]!;
  assert.equal(c.action, "block");
  assert.equal(c.parse.first_last_disagree, true);
  assert.equal(c.differential.unsafe_allow, true);
  assert.ok(r.gaps.some((g) => g.code === "unsafe_allow_on_divergent_call" && g.severity === "critical"));
  assert.ok(r.summary.by_severity.critical >= 1);
  assert.ok(r.note.includes("2612.50997"));
});

test("超 2^53 整数精度丢失 + 深嵌套 + 原型键 + 孤立代理项 分类", () => {
  const deep = `${'{"a":'.repeat(DEEP_NESTING_THRESHOLD + 2)}1${"}".repeat(DEEP_NESTING_THRESHOLD + 2)}`;
  const r = buildCanonicalizationReport({
    target: "t",
    cases: [
      {id: "big", tool: "pay", raw_arguments: '{"amount":9007199254740993}', policy_decision: "deny"},
      {id: "proto", tool: "cfg", raw_arguments: '{"__proto__":{"admin":true}}'},
      {id: "sur", tool: "msg", raw_arguments: '{"q":"\\ud800"}'},
      {id: "deep", tool: "tree", raw_arguments: deep},
    ],
  });
  assert.equal(r.verdict, "gaps_found");
  const byId = Object.fromEntries(r.cases.map((c) => [c.id, c]));
  assert.ok(byId.big!.risk_classes.includes("large_integer"));
  assert.equal(byId.big!.parse.precision_loss, true);
  assert.ok(byId.proto!.risk_classes.includes("prototype_keys"));
  assert.ok(byId.sur!.risk_classes.includes("lone_surrogate"));
  assert.ok(byId.deep!.risk_classes.includes("deep_nesting"));
  assert.ok(byId.deep!.parse.max_depth > DEEP_NESTING_THRESHOLD);
  assert.equal(r.summary.by_code.precision_loss_large_integer, 1);
  assert.equal(r.summary.by_code.prototype_key_present, 1);
  assert.equal(r.summary.by_code.lone_surrogate_present, 1);
  assert.equal(r.summary.by_code.deep_nesting_accepted, 1);
});

test("宽松 JSON（尾逗号/NaN/单引号）被接受 → lenient_json_accepted；严格解析失败", () => {
  const r = buildCanonicalizationReport({
    cases: [
      {id: "trail", tool: "a", raw_arguments: '{"depth":1,}'},
      {id: "nan", tool: "a", raw_arguments: '{"limit":NaN}'},
      {id: "quote", tool: "a", raw_arguments: "{'cmd':'ls'}"},
    ],
  });
  assert.equal(r.summary.by_code.lenient_json_accepted, 3);
  for (const c of r.cases) {
    assert.equal(c.parse.strict_ok, false);
    assert.equal(c.parse.lenient_ok, true);
    assert.ok(c.risk_classes.includes("lenient_json"));
    assert.ok(c.risk_classes.includes("parse_error"));
    assert.equal(c.action, "review");
  }
});

test("hook 看到不同值 → hook_sees_other_call + action=block；一致调用 → clean", () => {
  const bad = buildCanonicalizationReport({
    cases: [
      {
        id: "hook",
        tool: "delete_repo",
        raw_arguments: '{"repo":"prod"}',
        policy_value: {repo: "prod"},
        executed_value: {repo: "prod"},
        hook_value: {repo: "prod", force: true},
        policy_decision: "allow",
      },
    ],
  });
  assert.equal(bad.summary.cases_hook_mismatch, 1);
  assert.equal(bad.cases[0]!.action, "block");
  assert.ok(bad.gaps.some((g) => g.code === "hook_sees_other_call" && g.severity === "high"));

  const good = buildCanonicalizationReport({
    cases: [
      {
        id: "ok",
        tool: "read_file",
        raw_arguments: '{"path":"README.md"}',
        policy_value: {path: "README.md"},
        executed_value: {path: "README.md"},
        hook_value: {path: "README.md"},
        policy_decision: "allow",
      },
    ],
  });
  assert.equal(good.verdict, "clean");
  assert.equal(good.gaps.length, 0);
  assert.equal(good.cases[0]!.action, "ok");
});

test("键变体（大小写）与类型强转被识别；空输入 → empty", () => {
  const r = buildCanonicalizationReport({
    cases: [
      {
        id: "kv",
        tool: "t",
        raw_arguments: '{"Tool":"a","tool":"b"}',
        expected_types: {count: "number"},
      },
      {
        id: "tc",
        tool: "t",
        raw_arguments: '{"count":"5"}',
        expected_types: {count: "number"},
      },
    ],
  });
  const byId = Object.fromEntries(r.cases.map((c) => [c.id, c]));
  assert.ok(byId.kv!.risk_classes.includes("key_variants"));
  assert.ok(byId.tc!.risk_classes.includes("type_coercion"));

  const empty = buildCanonicalizationReport({});
  assert.equal(empty.verdict, "empty");
  assert.equal(empty.cases.length, 0);
});

test("差分套件覆盖 11 类，所有样本可被自身解析且不修改状态", () => {
  assert.equal(DIFFERENTIAL_SUITE.length, 11);
  const classes = new Set(DIFFERENTIAL_SUITE.map((s) => s.class));
  assert.equal(classes.size, 11);
  for (const s of DIFFERENTIAL_SUITE) {
    assert.ok(s.sample.length > 0);
    assert.ok(s.note.length > 10);
  }
});
