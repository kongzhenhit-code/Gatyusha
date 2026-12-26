import assert from "node:assert/strict";
import { test } from "node:test";
import { buildTaskHandoffReport, type TaskHandoffInput } from "../src/domains/tasks/task-handoff.ts";

const NOW = Date.parse("2026-12-27T00:00:00Z");
const HOUR = 3600_000;
const at = (ms: number) => new Date(NOW + ms).toISOString();

const readyInput = (): TaskHandoffInput => ({
  task: {id: 1, name: "授权内渗透", status: "running", paused: false, updated_at: at(-HOUR)},
  intents: [{id: 10, title: "枚举目录", state: "in_progress", attempts: 1, last_error: "", updated_at: at(-HOUR)}],
  checkpoints: [{intent_id: 10, revision: 2, checkpoint: {progress: "已枚举 80% 目录", next_step: "继续枚举剩余目录并记录结果", blockers: "", evidence_ids: [101]}, updated_at: at(-HOUR)}],
  open_goals: [{id: 1, title: "拿到管理后台入口", state: "met", priority: 1, resolution: {summary: "已找到"}}],
  follow_ups: [{id: 1, question: "是否已确认", next_step: "", state: "answered", intent_id: 10}],
  milestones: [{id: "m1", title: "发现入口", status: "done", claimed_complete: true, evidence_ids: [101], intent_id: 10}],
  valid_evidence_ids: [101],
});

test("交接无缺口 → checkpoint_progress 100 分、binary_complete=true、7 个检查点全过、权重合计 100", () => {
  const r = buildTaskHandoffReport(readyInput(), NOW);
  const cp = r.checkpoint_progress;
  assert.equal(cp.score, 100);
  assert.equal(cp.binary_complete, true);
  assert.equal(cp.checkpoints_total, 7);
  assert.equal(cp.passed, 7);
  assert.deepEqual(cp.failed, []);
  assert.equal(cp.checkpoints.reduce((s, c) => s + c.weight, 0), 100);
  assert.ok(cp.note.includes("OSWorld 2.0") && cp.note.includes("20.6%") && cp.note.includes("54.8%"));
  assert.equal(r.verdict, "ready_for_handoff");
});

test("存在缺口时给出部分分：缺检查点(-20)/未完成目标(-15)/待回答跟进(-10)/里程碑无证据(-15) → 40 分且 binary_complete=false", () => {
  const input: TaskHandoffInput = {
    task: {id: 2, name: "任务二", status: "running", paused: false, updated_at: at(-HOUR)},
    intents: [{id: 20, title: "验证注入点", state: "in_progress", attempts: 2, last_error: "", updated_at: at(-HOUR)}],
    checkpoints: [],
    open_goals: [{id: 2, title: "拿到 shell", state: "open", priority: 1}],
    follow_ups: [{id: 2, question: "是否需要补证", next_step: "", state: "pending", intent_id: 20}],
    milestones: [{id: "m2", title: "命令执行", status: "done", claimed_complete: true, evidence_ids: [], intent_id: 20}],
    valid_evidence_ids: [101],
  };
  const r = buildTaskHandoffReport(input, NOW);
  const cp = r.checkpoint_progress;
  assert.equal(cp.binary_complete, false);
  assert.equal(cp.score, 40);
  assert.equal(cp.passed, 3);
  assert.deepEqual(cp.failed.sort(), ["active_intents_checkpointed", "follow_ups_answered", "goals_resolved", "milestones_evidence_backed"]);
  const byId = new Map(cp.checkpoints.map((c) => [c.id, c]));
  assert.equal(byId.get("active_intents_checkpointed")!.passed, false);
  assert.equal(byId.get("no_stale_checkpoints")!.passed, true);
  assert.equal(byId.get("active_intents_next_step")!.passed, true, "缺检查点时不会同时记 next_step 缺口，避免重复扣分");
  assert.ok(r.gaps.some((g) => g.code === "intent_active_without_checkpoint"));
});
