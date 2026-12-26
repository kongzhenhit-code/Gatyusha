import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildCompletionHandoffAdvisory,
  COMPLETION_HANDOFF_TOP_GAPS,
  type TaskHandoffInput,
} from "../src/domains/tasks/task-handoff.ts";

const NOW = Date.parse("2026-12-27T00:00:00Z");
const at = (offsetMs: number) => new Date(NOW + offsetMs).toISOString();
const HOUR = 3_600_000;

const base = (over: Partial<TaskHandoffInput> = {}): TaskHandoffInput => ({
  task: {id: 3, name: "结案复审夹具", status: "running", paused: false, updated_at: at(-HOUR)},
  intents: [],
  checkpoints: [],
  open_goals: [],
  follow_ups: [],
  milestones: [],
  valid_evidence_ids: [101],
  ...over,
});

test("干净任务：advisory 标记为只提醒不阻断，计数归零，note 说明不改变结案判定", () => {
  const input = base({
    intents: [{id: 1, title: "已完成意图", state: "done", updated_at: at(-2 * HOUR)}],
    checkpoints: [{intent_id: 1, revision: 1, checkpoint: {progress: "完成"}, updated_at: at(-2 * HOUR)}],
    milestones: [{id: "goal:10", title: "目标一", status: "done", claimed_complete: true, evidence_ids: [101]}],
  });
  const snapshot = JSON.stringify(input);
  const advisory = buildCompletionHandoffAdvisory(input, NOW);

  assert.equal(advisory.advisory, true);
  assert.equal(advisory.blocking, false);
  assert.equal(advisory.verdict, "ready_for_handoff");
  assert.equal(advisory.stalled, false);
  assert.deepEqual(advisory.counts, {
    gaps_high: 0,
    gaps_medium: 0,
    gaps_low: 0,
    active_intents: 0,
    without_checkpoint: 0,
    stale_checkpoints: 0,
    milestones_unverified: 0,
  });
  assert.deepEqual(advisory.top_gaps, []);
  assert.ok(advisory.note.includes("仅提醒、不阻断结案"));
  assert.ok(advisory.note.includes("不改变目标达成与未完成工作的结案判定"));
  assert.ok(advisory.brief.length > 0 && advisory.brief.length <= 9);
  assert.equal(JSON.stringify(input), snapshot, "advisory 不得修改输入");
});

test("存在缺口时 top_gaps 按 high → medium → low 稳定排序且最多 5 条", () => {
  const advisory = buildCompletionHandoffAdvisory(
    base({
      intents: [
        {id: 1, title: "无检查点意图", state: "running", attempts: 1, updated_at: at(-HOUR)},
        {
          id: 2,
          title: "陈旧阻塞意图",
          state: "blocked",
          attempts: 2,
          last_error: "403",
          updated_at: at(-HOUR),
        },
        {id: 3, title: "已完成无结论", state: "done", updated_at: at(-HOUR)},
      ],
      checkpoints: [
        {
          intent_id: 2,
          revision: 2,
          checkpoint: {progress: "卡住", next_step: "", blockers: "等待白名单", evidence_ids: [101, 999]},
          updated_at: at(-40 * HOUR),
        },
      ],
      open_goals: [{id: 10, title: "目标未完成", state: "open"}],
      follow_ups: [{id: 501, question: "待回答", next_step: "检查", state: "pending", intent_id: 1}],
    }),
    NOW,
  );

  assert.equal(advisory.verdict, "gaps_found");
  assert.equal(advisory.stalled, false);
  assert.equal(advisory.top_gaps.length, COMPLETION_HANDOFF_TOP_GAPS);
  assert.equal(advisory.top_gaps[0]!.code, "intent_active_without_checkpoint");
  assert.equal(advisory.top_gaps[0]!.severity, "high");
  assert.equal(advisory.top_gaps[0]!.intent_id, 1);
  // 严重度单调不增（high → medium → low）
  const rank = {high: 0, medium: 1, low: 2};
  for (let i = 1; i < advisory.top_gaps.length; i++) {
    assert.ok(rank[advisory.top_gaps[i]!.severity] >= rank[advisory.top_gaps[i - 1]!.severity]);
  }
  assert.ok(advisory.top_gaps.every((g) => g.detail.length > 0 && g.recommendation.length > 0));
  assert.equal(advisory.counts.gaps_high, 1);
  assert.equal(advisory.counts.gaps_medium, 4);
  assert.equal(advisory.counts.gaps_low, 2);
  assert.equal(advisory.counts.without_checkpoint, 1);
  assert.equal(advisory.counts.stale_checkpoints, 1);
  // medium 缺口中按原始顺序稳定展示：陈旧/阻塞/引用失效/last_error
  assert.ok(advisory.top_gaps.slice(1).every((g) => g.severity !== "low"));
});

test("大量缺口截断与停滞透传：130 个缺检查点意图只保留 5 条高优先，stalled 保持", () => {
  const intents = Array.from({length: 130}, (_, i) => ({
    id: i + 1,
    title: `意图 ${i + 1}`,
    state: "running",
    attempts: 0,
    updated_at: at(-HOUR),
  }));
  const advisory = buildCompletionHandoffAdvisory(base({intents}), NOW);
  assert.equal(advisory.verdict, "stalled");
  assert.equal(advisory.stalled, true);
  assert.equal(advisory.top_gaps.length, COMPLETION_HANDOFF_TOP_GAPS);
  assert.ok(advisory.top_gaps.every((g) => g.severity === "high" && g.code === "intent_active_without_checkpoint"));
  assert.deepEqual(advisory.top_gaps.map((g) => g.intent_id), [1, 2, 3, 4, 5]);
  assert.equal(advisory.counts.gaps_high, 100);
  assert.equal(advisory.counts.active_intents, 130);
  assert.equal(advisory.counts.without_checkpoint, 130);

  // 里程碑声称完成但无证据 → 高优先缺口并计入 milestones_unverified
  const milestone = buildCompletionHandoffAdvisory(
    base({
      intents: [{id: 1, title: "活跃", state: "running", updated_at: at(-HOUR)}],
      checkpoints: [
        {intent_id: 1, revision: 1, checkpoint: {next_step: "继续验证", evidence_ids: [101]}, updated_at: at(-HOUR)},
      ],
      milestones: [{id: "goal:9", title: "目标九", status: "done", claimed_complete: true, evidence_ids: []}],
    }),
    NOW,
  );
  assert.equal(milestone.counts.milestones_unverified, 1);
  assert.equal(milestone.top_gaps[0]!.code, "milestone_claimed_without_evidence");
  assert.equal(milestone.top_gaps[0]!.milestone_id, "goal:9");
  assert.ok(milestone.top_gaps[0]!.detail.includes("目标九"));
});
