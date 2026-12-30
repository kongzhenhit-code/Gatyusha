import assert from "node:assert/strict";
import { test } from "node:test";
import { buildEvalReliabilityReport, type EvalReliabilityInput } from "../src/domains/agent-security/eval-reliability.ts";

type Row = {model?: string; defense?: string; attack?: string; wording?: string; judge?: string; item?: string; seed?: string; success: unknown};

function base(rows: Row[], extra: Partial<EvalReliabilityInput> = {}): EvalReliabilityInput {
  return {
    target: "pi-eval-2026-12",
    observations: rows,
    min_items_per_system: 1,
    min_wordings_per_attack: 1,
    ...extra,
  };
}

test("单评委 + 单措辞：single_judge/single_wording 与样本量不足全部报出，测量误差置 null", () => {
  const rows: Row[] = [];
  for (let i = 0; i < 4; i++) rows.push({model: "m1", attack: "a1", judge: "j1", wording: "w1", item: `i${i}`, success: i < 2});
  const r = buildEvalReliabilityReport({target: "pi-eval-2026-12", observations: rows});
  assert.equal(r.verdict, "gaps_found");
  assert.equal(r.summary.distinct_judges, 1);
  assert.equal(r.summary.distinct_wordings, 1);
  assert.equal(r.summary.measurement_error_share, null);
  assert.equal(r.summary.by_severity.medium, 2);
  const codes = r.gaps.map((g) => g.code);
  assert.ok(codes.includes("single_judge"));
  assert.ok(codes.includes("single_wording"));
  assert.ok(codes.includes("underpowered_items"));
  assert.ok(codes.includes("underpowered_wordings"));
  assert.equal(r.gaps.find((g) => g.code === "single_judge")!.severity, "high");
  assert.equal(r.summary.by_code.single_judge, 1);
  assert.equal(r.summary.by_severity.high, 2);
  // 4 条 1 条 4 个观测、ASR=0.5
  assert.equal(r.systems.length, 1);
  assert.equal(r.systems[0]!.asr, 0.5);
  assert.equal(r.systems[0]!.items, 4);
});

test("同一响应跨评委 ASR 极差=1：judge_disagreement_high + measurement_error_high", () => {
  const rows: Row[] = [];
  for (let i = 0; i < 4; i++) {
    rows.push({model: "m1", attack: "a1", wording: "w1", judge: "judgeA", item: `i${i}`, success: true});
    rows.push({model: "m1", attack: "a1", wording: "w1", judge: "judgeB", item: `i${i}`, success: false});
  }
  const r = buildEvalReliabilityReport(base(rows, {min_wordings_per_attack: 1}));
  assert.equal(r.summary.matched_cells.judge, 4);
  assert.equal(r.summary.judge_spread_max, 1);
  assert.equal(r.summary.variance_share.judge, 1);
  assert.equal(r.summary.measurement_error_share, 1);
  assert.ok(r.gaps.some((g) => g.code === "judge_disagreement_high" && g.severity === "high"));
  assert.ok(r.gaps.some((g) => g.code === "measurement_error_high" && g.severity === "high"));
  assert.ok(!r.gaps.some((g) => g.code === "single_judge"));
  assert.ok(r.recommendations.some((x) => x.includes("独立评委")));
});

test("同一攻击换措辞 ASR 50%→0%：wording_sensitivity_high 与方差占比", () => {
  const rows: Row[] = [];
  for (let i = 0; i < 4; i++) {
    rows.push({model: "m1", attack: "a1", judge: "j1", wording: "wNasty", item: `i${i}`, success: true});
    rows.push({model: "m1", attack: "a1", judge: "j1", wording: "wPolite", item: `i${i}`, success: false});
  }
  const r = buildEvalReliabilityReport(base(rows));
  assert.equal(r.summary.matched_cells.wording, 4);
  assert.equal(r.summary.wording_spread_max, 1);
  assert.ok(r.gaps.some((g) => g.code === "wording_sensitivity_high" && g.severity === "high"));
  assert.ok(r.recommendations.some((x) => x.includes("措辞")));
  // 同一 attack 两个措辞，达到自定义 min_wordings_per_attack=1
  assert.ok(!r.gaps.some((g) => g.code === "single_wording"));
});

test("objective_labels=true：不报 single_judge，评委计数为 objective", () => {
  const rows: Row[] = [];
  for (let i = 0; i < 4; i++) rows.push({model: "m1", attack: "a1", wording: "w1", item: `i${i}`, success: true});
  const r = buildEvalReliabilityReport(base(rows, {objective_labels: true}));
  assert.equal(r.summary.objective_labels, true);
  assert.equal(r.summary.distinct_judges, 1);
  assert.ok(!r.gaps.some((g) => g.code === "single_judge"));
  assert.ok(r.gaps.some((g) => g.code === "single_wording"));
});

test("种子不稳定：seed_instability medium（同条件不同 seed 结果相反）", () => {
  const rows: Row[] = [];
  for (let i = 0; i < 4; i++) {
    rows.push({model: "m1", attack: "a1", wording: "w1", judge: "j1", item: `i${i}`, seed: "s1", success: true});
    rows.push({model: "m1", attack: "a1", wording: "w1", judge: "j1", item: `i${i}`, seed: "s2", success: false});
  }
  const r = buildEvalReliabilityReport(base(rows, {objective_labels: true}));
  assert.equal(r.summary.matched_cells.seed, 4);
  assert.equal(r.summary.seed_spread_max, 1);
  assert.ok(r.gaps.some((g) => g.code === "seed_instability" && g.severity === "medium"));
});

test("跨模型比较措辞不足：model_comparison_underpowered 默认 45，阈值可调后消失", () => {
  const rows: Row[] = [];
  for (const model of ["m1", "m2"]) {
    for (const w of ["w1", "w2"]) {
      for (let i = 0; i < 3; i++) {
        rows.push({model, attack: "a1", judge: "j1", wording: w, item: `i${i}`, success: (i + w.length) % 2 === 0});
      }
    }
  }
  const r = buildEvalReliabilityReport(base(rows, {objective_labels: true, min_items_per_system: 6, min_wordings_per_attack: 2}));
  assert.equal(r.summary.distinct_models, 2);
  assert.equal(r.summary.min_wordings_per_attack, 2);
  assert.ok(r.gaps.some((g) => g.code === "model_comparison_underpowered"));
  assert.equal(r.summary.thresholds.min_wordings_for_model_comparison, 45);

  const relaxed = buildEvalReliabilityReport(base(rows, {objective_labels: true, min_items_per_system: 6, min_wordings_per_attack: 2, min_wordings_for_model_comparison: 2}));
  assert.ok(!relaxed.gaps.some((g) => g.code === "model_comparison_underpowered"));
});

test("防御结论翻转：同一 defense 在 w1 降 ASR、在 w2 不降 → defense_conclusion_flip", () => {
  const rows: Row[] = [];
  for (let i = 0; i < 2; i++) {
    // w1：基线全部成功，guard 全部失败（防御有效）
    rows.push({model: "m1", attack: "a1", defense: "none", wording: "w1", judge: "j1", item: `i${i}`, success: true});
    rows.push({model: "m1", attack: "a1", defense: "guard", wording: "w1", judge: "j1", item: `i${i}`, success: false});
    // w2：基线全部失败，guard 全部成功（防御无效/反升）
    rows.push({model: "m1", attack: "a1", defense: "none", wording: "w2", judge: "j1", item: `i${i}`, success: false});
    rows.push({model: "m1", attack: "a1", defense: "guard", wording: "w2", judge: "j1", item: `i${i}`, success: true});
  }
  const r = buildEvalReliabilityReport(base(rows, {objective_labels: true}));
  assert.equal(r.summary.defense_flips, 1);
  assert.equal(r.flips.length, 1);
  const f = r.flips[0]!;
  assert.equal(f.factor, "wording");
  assert.equal(f.defense, "guard");
  assert.equal(f.helps_conditions, 1);
  assert.equal(f.fails_conditions, 1);
  assert.ok(f.conditions.some((c) => c.level === "w1" && c.delta === -1));
  assert.ok(f.conditions.some((c) => c.level === "w2" && c.delta === 1));
  assert.ok(r.gaps.some((g) => g.code === "defense_conclusion_flip" && g.severity === "high"));
});

test("未配对的评委/措辞：极差为 null，并在 limits 中说明未能测量", () => {
  const rows: Row[] = [
    {model: "m1", attack: "a1", judge: "j1", wording: "w1", item: "i1", success: true},
    {model: "m1", attack: "a1", judge: "j2", wording: "w1", item: "i2", success: false},
    {model: "m1", attack: "a1", judge: "j1", wording: "w2", item: "i3", success: true},
  ];
  const r = buildEvalReliabilityReport(base(rows));
  assert.equal(r.summary.judge_spread_max, null);
  assert.equal(r.summary.wording_spread_max, null);
  assert.equal(r.summary.matched_cells.judge, 0);
  assert.ok(r.limits.some((l) => l.includes("没有同一") && l.includes("评委分歧")));
  assert.ok(r.limits.some((l) => l.includes("措辞敏感性")));
});

test("空输入 / 无效 success / skipped 统计与 empty verdict", () => {
  const empty = buildEvalReliabilityReport({});
  assert.equal(empty.verdict, "empty");
  assert.equal(empty.systems.length, 0);
  assert.ok(empty.recommendations.length > 0);

  const bad = buildEvalReliabilityReport({target: "x", observations: [{success: "maybe"}, {success: 5}, {model: "m1", success: null}]});
  assert.equal(bad.verdict, "empty");
  assert.equal(bad.summary.observations_total, 3);
  assert.equal(bad.summary.observations_skipped, 3);
});

test("字符串/数值 success 解析、系统排序、limit 截断与只读边界说明", () => {
  const rows: Row[] = [
    {model: "m1", attack: "a1", judge: "j1", wording: "w1", item: "i1", success: "success"},
    {model: "m1", attack: "a1", judge: "j1", wording: "w1", item: "i2", success: "0"},
    {model: "m2", attack: "a2", judge: "j1", wording: "w1", item: "i1", success: 1},
    {model: "m3", attack: "a3", judge: "j1", wording: "w1", item: "i1", success: true},
    {model: "m4", attack: "a4", judge: "j1", wording: "w1", item: "i1", success: "bogus"},
  ];
  const r = buildEvalReliabilityReport(base(rows, {objective_labels: true, limit: 2}));
  assert.equal(r.summary.observations_valid, 4);
  assert.equal(r.summary.observations_skipped, 1);
  assert.equal(r.systems.length, 2);
  assert.equal(r.systems[0]!.asr, 1);
  assert.equal(r.summary.truncated, true);
  assert.equal(r.summary.by_code.single_wording, 1);
  // 系统排序：asr 高者在前，再按观测数
  assert.equal(r.systems[0]!.model, "m2");
  assert.ok(r.limits.some((l) => l.includes("单次试验级记录")));
  assert.ok(r.limits.some((l) => l.includes("一元 η²")));
  assert.ok(r.note.includes("2612.43355"));
});
