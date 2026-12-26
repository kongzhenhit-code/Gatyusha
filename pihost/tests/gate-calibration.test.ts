import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildGateCalibrationReport,
  CALIBRATION_NOW,
} from "../src/domains/findings/gate-calibration.ts";

test("门校准：六个门 × 12 个夹具全部符合预期 → calibrated", () => {
  const r = buildGateCalibrationReport();
  assert.equal(r.verdict, "calibrated");
  assert.deepEqual(r.summary, {
    gates_total: 6,
    fixtures_total: 12,
    known_bad_total: 6,
    known_bad_caught: 6,
    known_good_total: 6,
    known_good_clean: 6,
    passed: 12,
    failed: 0,
    pass_rate: 1,
  });
  assert.deepEqual(r.failed_ids, []);
  assert.ok(r.results.every((x) => x.passed && x.observed.length > 0 && x.expectation.length > 0));
  assert.ok(r.note.includes("通过清单≠结论正确"));
  assert.ok(r.note.includes("gate-calibration-v1"));
});

test("门登记表：每个门都有比较对象、输入来源与防自指说明，且每个门同时有已知坏/已知好夹具", () => {
  const r = buildGateCalibrationReport();
  const gateIds = r.gates.map((g) => g.gate).sort();
  assert.deepEqual(gateIds, [
    "claim_grounding",
    "evidence_authenticity",
    "evidence_gate",
    "poc_adjudication",
    "task_handoff",
    "verification_oracles",
  ]);
  for (const g of r.gates) {
    assert.ok(g.title.length > 0, g.gate);
    assert.ok(g.what_it_compares.length > 10, g.gate);
    assert.ok(g.input_sources.length > 0, g.gate);
    assert.ok(g.self_referential_guard.length > 10, g.gate);
    const cases = r.results.filter((x) => x.gate === g.gate);
    assert.ok(cases.some((x) => x.role === "known_bad"), `${g.gate} 缺已知坏夹具`);
    assert.ok(cases.some((x) => x.role === "known_good"), `${g.gate} 缺已知好夹具`);
  }
  // 关键防自指声明
  const auth = r.gates.find((g) => g.gate === "evidence_authenticity")!;
  assert.ok(auth.self_referential_guard.includes("不采信正文自述"));
  const adj = r.gates.find((g) => g.gate === "poc_adjudication")!;
  assert.ok(adj.self_referential_guard.includes("PoC 源码"));
  const ev = r.gates.find((g) => g.gate === "evidence_gate")!;
  assert.ok(ev.self_referential_guard.includes("通过清单≠结论正确"));
});

test("确定性：重复调用输出一致；建议与限制明确不把通过当结论正确", () => {
  const a = buildGateCalibrationReport();
  const b = buildGateCalibrationReport();
  assert.deepEqual(a, b);
  assert.equal(CALIBRATION_NOW, Date.parse("2026-12-27T00:00:00Z"));
  assert.ok(a.recommendations.some((x) => x.includes("校准通过只说明") && x.includes("不代表任何具体发现的结论正确")));
  assert.ok(a.recommendations.some((x) => x.includes("比较什么") && x.includes("应用记录还是模型文本")));
  assert.ok(a.limitations.some((x) => x.includes("不读取任何任务/数据库记录")));
  assert.ok(a.limitations.some((x) => x.includes("固定时间基准")));
});
