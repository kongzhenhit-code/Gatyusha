import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildTaskProgressReport,
  DEFAULT_STALL_MINUTES,
  type ProgressNodeInput,
  type TaskProgressInput,
} from "../src/domains/exploration/progress.ts";

const NOW = "2026-12-27T01:00:00Z";
const nowMs = Date.parse(NOW);
const ago = (minutes: number) => new Date(nowMs - minutes * 60000).toISOString();

const baseTask = {id: 7, status: "running", execution_mode: "standard", created_at: ago(120)};
const openGoal: ProgressNodeInput = {id: 1, kind: "goal", state: "open"};
const runningIntent: ProgressNodeInput = {id: 2, kind: "intent", state: "running", created_at: ago(30)};
const factAt = (minutes: number, id = 3): ProgressNodeInput => ({id, kind: "fact", state: "confirmed", summary: "发现新的接口信息", created_at: ago(minutes)});
const findingAt = (minutes: number, id = 4, verification = "verified"): ProgressNodeInput => ({
  id, kind: "finding", state: "confirmed", summary: "确认漏洞", created_at: ago(minutes), verification_status: verification,
});
const build = (overrides: Partial<TaskProgressInput> = {}) =>
  buildTaskProgressReport({task: baseTask, nodes: [openGoal, runningIntent, factAt(5)], now: NOW, ...overrides});

test("有近期新证据与运行中意图 → advancing/continue", () => {
  const r = build({nodes: [openGoal, runningIntent, factAt(5), findingAt(10)]});
  assert.equal(r.summary.posture, "advancing");
  assert.equal(r.summary.recommended_action, "continue");
  assert.equal(r.summary.minutes_since_progress, 5);
  assert.equal(r.summary.evidence_last_60m, 2);
  assert.equal(r.summary.facts_total, 1);
  assert.equal(r.summary.findings_total, 1);
  assert.equal(r.summary.verified_findings, 1);
  assert.equal(r.summary.unverified_findings, 0);
  assert.deepEqual(r.alerts, []);
  assert.equal(r.last_progress?.kind, "fact");
  assert.equal(r.last_progress_at, ago(5));
  assert.equal(r.summary.elapsed_minutes, 120);
  assert.ok(r.next_steps.some((s) => s.includes("保持当前节奏")));
});

test("无新证据达到阈值一半（20/30 分钟）且仍在运行 → slow/refocus", () => {
  const r = build({nodes: [openGoal, runningIntent, factAt(20)]});
  assert.equal(r.summary.posture, "slow");
  assert.equal(r.summary.recommended_action, "refocus");
  assert.ok(!r.alerts.includes("no_progress_window"));
  assert.ok(r.next_steps.some((s) => s.includes("缩小")));
});

test("超过停滞阈值且有在途意图 → stalled/refocus + no_progress_window 告警", () => {
  const r = build({nodes: [openGoal, runningIntent, factAt(45)]});
  assert.equal(r.summary.posture, "stalled");
  assert.equal(r.summary.recommended_action, "refocus");
  assert.ok(r.alerts.includes("no_progress_window"));
  assert.equal(r.summary.minutes_since_progress, 45);
  assert.equal(r.summary.stall_threshold_minutes, DEFAULT_STALL_MINUTES);
  assert.ok(r.reasons.some((s) => s.includes("最近一次新事实/发现证据在 45 分钟前")));
  assert.ok(r.next_steps.some((s) => s.includes("收束")));
  assert.ok(r.next_steps.some((s) => s.includes("audit_finding_evidence")));
});

test("连续 3 个意图结束却无新证据（即使刚有证据）→ stalled + silent_intent_streak", () => {
  const nodes: ProgressNodeInput[] = [
    openGoal, runningIntent, factAt(10),
    {id: 12, kind: "intent", state: "exhausted", completed_at: ago(4)},
    {id: 10, kind: "intent", state: "blocked", completed_at: ago(3)},
    {id: 11, kind: "intent", state: "done", completed_at: ago(1)},
  ];
  const r = build({nodes});
  assert.equal(r.summary.posture, "stalled");
  assert.equal(r.summary.silent_intent_streak, 3);
  assert.deepEqual(r.summary.silent_intent_ids, [11, 10, 12]);
  assert.equal(r.summary.exhausted_intents, 1);
  assert.equal(r.summary.blocked_intents, 1);
  assert.equal(r.summary.done_intents, 1);
  assert.ok(r.alerts.includes("silent_intent_streak"));
  assert.ok(r.reasons.some((s) => s.includes("3 个意图")));
});

test("仅在最后一次证据之后的终态意图计入无产出连击；stopped 不计入", () => {
  const nodes: ProgressNodeInput[] = [
    openGoal, runningIntent, factAt(5),
    {id: 21, kind: "intent", state: "done", completed_at: ago(8)}, // 证据之前结束
    {id: 22, kind: "intent", state: "stopped", completed_at: ago(1)}, // 主动停止不算无产出尝试
    {id: 23, kind: "intent", state: "blocked", completed_at: ago(2)},
  ];
  const r = build({nodes});
  assert.equal(r.summary.silent_intent_streak, 1);
  assert.equal(r.summary.stopped_intents, 1);
  assert.equal(r.summary.posture, "advancing");
  assert.deepEqual(r.alerts, []);
});

test("无在途意图、仍有开放目标 → needs_planning/plan_next", () => {
  const r = build({nodes: [openGoal, factAt(60)]});
  assert.equal(r.summary.posture, "needs_planning");
  assert.equal(r.summary.recommended_action, "plan_next");
  assert.ok(!r.alerts.includes("no_progress_window"));
  assert.ok(r.next_steps.some((s) => s.includes("新增探索方向")));
});

test("无在途意图且目标已达成/证据齐备 → converging/verify_and_close", () => {
  const r = build({
    nodes: [
      {id: 1, kind: "goal", state: "met"},
      findingAt(30, 4, "verified"),
      findingAt(20, 5, "verified"),
    ],
  });
  assert.equal(r.summary.posture, "converging");
  assert.equal(r.summary.recommended_action, "verify_and_close");
  assert.equal(r.summary.met_goals, 1);
  assert.equal(r.summary.verified_findings, 2);
  assert.equal(r.summary.unverified_findings, 0);
  assert.deepEqual(r.alerts, []);
  assert.ok(r.next_steps.some((s) => s.includes("核对在途验证")));
  assert.ok(r.next_steps.some((s) => s.includes("逐目标核对里程碑")));
});

test("存在未复核漏洞 → unverified_findings 告警与复核建议", () => {
  const r = build({
    nodes: [
      {id: 1, kind: "goal", state: "met"},
      findingAt(20, 5, "verified"),
      findingAt(10, 6, "not_reviewed"),
    ],
  });
  assert.equal(r.summary.posture, "converging");
  assert.equal(r.summary.verified_findings, 1);
  assert.equal(r.summary.unverified_findings, 1);
  assert.ok(r.alerts.includes("unverified_findings"));
  assert.ok(r.next_steps.some((s) => s.includes("未完成独立复核")));
});

test("任务已 done 但仍有开放目标/运行意图 → closed + premature_completion_risk", () => {
  const r = build({
    task: {...baseTask, status: "done"},
    nodes: [openGoal, runningIntent, factAt(5), findingAt(3, 4, "not_reviewed")],
  });
  assert.equal(r.summary.posture, "closed");
  assert.equal(r.summary.recommended_action, "none");
  assert.ok(r.alerts.includes("premature_completion_risk"));
  assert.ok(r.alerts.includes("unverified_findings"));
  assert.ok(r.reasons.some((s) => s.includes("提前宣布完成")));
  assert.ok(r.next_steps.some((s) => s.includes("恢复任务")));
});

test("正常关闭的任务不报提前完成；done 且目标全达成", () => {
  const r = build({
    task: {...baseTask, status: "done"},
    nodes: [{id: 1, kind: "goal", state: "met"}, findingAt(30, 4, "verified")],
  });
  assert.equal(r.summary.posture, "closed");
  assert.ok(!r.alerts.includes("premature_completion_risk"));
  assert.ok(r.next_steps.some((s) => s.includes("任务已关闭")));
});

test("未登记目标且有在途意图 → no_goals 告警并建议 set_goals", () => {
  const r = build({nodes: [runningIntent, factAt(5)]});
  assert.equal(r.summary.posture, "advancing");
  assert.ok(r.alerts.includes("no_goals"));
  assert.ok(r.next_steps.some((s) => s.includes("set_goals")));
});

test("stall_minutes 可调：45 分钟无进展在 60 分钟阈值下仅 slow，默认阈值下 stalled", () => {
  const fast = build({nodes: [openGoal, runningIntent, factAt(45)], stall_minutes: 60});
  assert.equal(fast.summary.posture, "slow");
  assert.equal(fast.summary.stall_threshold_minutes, 60);
  const normal = build({nodes: [openGoal, runningIntent, factAt(45)]});
  assert.equal(normal.summary.posture, "stalled");
  const tiny = build({nodes: [openGoal, runningIntent, factAt(8)], stall_minutes: 10});
  assert.equal(tiny.summary.posture, "slow");
  assert.equal(build({nodes: [openGoal, runningIntent, factAt(8)]}).summary.posture, "advancing");
});

test("dismissed 事实不计入证据进展，缺时间戳时不崩溃", () => {
  const r = build({
    nodes: [
      {id: 1, kind: "fact", state: "dismissed", created_at: ago(1)},
      {id: 2, kind: "goal", state: "open"},
      {id: 3, kind: "intent", state: "running"},
    ],
  });
  assert.equal(r.summary.facts_total, 0);
  assert.equal(r.summary.minutes_since_progress, 120);
  assert.ok(r.alerts.includes("no_progress_window"));
  assert.equal(r.last_progress, null);

  const empty = buildTaskProgressReport({task: {id: "abc", status: "running"}, nodes: [], now: NOW});
  assert.equal(empty.summary.task_id, null);
  assert.equal(empty.summary.minutes_since_progress, null);
  assert.equal(empty.summary.posture, "needs_planning");
  assert.deepEqual(empty.alerts.includes("no_goals"), true);
  assert.deepEqual(empty.alerts.includes("insufficient_timing_data"), false);
});

test("数字字符串任务 id 归一化，缺少可解析时间且有在途意图时给出 timing 告警", () => {
  const r = buildTaskProgressReport({
    task: {id: "9", status: "running"},
    nodes: [{kind: "goal", state: "open"}, {kind: "intent", state: "open"}],
    now: "not-a-date",
  });
  assert.equal(r.summary.task_id, 9);
  assert.equal(r.summary.minutes_since_progress, null);
  assert.ok(r.alerts.includes("insufficient_timing_data"));
  assert.equal(r.summary.posture, "advancing");
});
