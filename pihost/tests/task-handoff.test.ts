import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildTaskHandoffReport,
  HANDOFF_GAP_OUTPUT_LIMIT,
  type TaskHandoffInput,
} from "../src/domains/tasks/task-handoff.ts";

const NOW = Date.parse("2026-12-27T00:00:00Z");
const at = (offsetMs: number) => new Date(NOW + offsetMs).toISOString();
const HOUR = 3_600_000;

const baseInput = (over: Partial<TaskHandoffInput> = {}): TaskHandoffInput => ({
  task: {id: 7, name: "示例渗透任务", status: "running", paused: false, updated_at: at(-HOUR)},
  intents: [],
  checkpoints: [],
  open_goals: [],
  follow_ups: [],
  milestones: [],
  valid_evidence_ids: [101],
  ...over,
});

const freshCheckpoint = (intentId: number, over: Record<string, unknown> = {}) => ({
  intent_id: intentId,
  revision: 2,
  checkpoint: {
    progress: "已完成登录态下的搜索接口探测",
    next_step: "对 /api/search 的 q 参数做布尔盲注对照验证",
    blockers: "",
    evidence_ids: [101],
    ...over,
  },
  updated_at: at(-HOUR),
});

test("交接就绪：活跃意图有新鲜检查点与下一步、里程碑有证据 → ready_for_handoff", () => {
  const report = buildTaskHandoffReport(
    baseInput({
      intents: [
        {id: 1, title: "验证搜索接口注入", state: "running", attempts: 1, last_error: "", updated_at: at(-2 * HOUR)},
        {id: 2, title: "已完成的目录枚举", state: "done", attempts: 1, last_error: "", updated_at: at(-3 * HOUR)},
      ],
      checkpoints: [
        freshCheckpoint(1),
        {intent_id: 2, revision: 1, checkpoint: {progress: "完成", next_step: "", blockers: ""}, updated_at: at(-3 * HOUR)},
      ],
      open_goals: [{id: 10, title: "证明搜索接口存在注入", state: "open", priority: 5}],
      milestones: [{id: "goal:11", title: "完成登录", status: "done", claimed_complete: true, evidence_ids: [201]}],
    }),
    NOW,
  );

  assert.equal(report.verdict, "ready_for_handoff");
  assert.equal(report.stalled, false);
  assert.equal(report.gaps.length, 0);
  assert.equal(report.summary.intents_total, 2);
  assert.equal(report.summary.active_intents, 1);
  assert.equal(report.summary.completed_intents, 1);
  assert.equal(report.summary.with_checkpoint, 1);
  assert.equal(report.summary.without_checkpoint, 0);
  assert.equal(report.summary.stale_checkpoints, 0);
  assert.equal(report.summary.open_goals, 1);
  assert.equal(report.summary.milestones_total, 1);
  assert.equal(report.summary.milestones_unverified, 0);
  assert.equal(report.resume_queue.length, 1);
  assert.equal(report.resume_queue[0]!.intent_id, 1);
  assert.equal(report.resume_queue[0]!.priority, 40);
  assert.equal(report.resume_queue[0]!.next_step, "对 /api/search 的 q 参数做布尔盲注对照验证");
  assert.ok(report.handoff_brief[0]!.includes("活跃意图 1 / 总 2"));
  assert.ok(report.recommendations.some((r) => r.includes("交接状态良好")));
  assert.ok(report.recommendations.some((r) => r.includes("只读纯函数")));
  assert.ok(report.limits.some((l) => l.includes("默认 24 小时")));
});

test("缺口识别：缺检查点 / 陈旧检查点 / 阻塞 / 引用失效 / last_error / 目标 / 跟进问题", () => {
  const report = buildTaskHandoffReport(
    baseInput({
      intents: [
        {id: 1, title: "无检查点意图", state: "running", attempts: 1, last_error: "", updated_at: at(-HOUR)},
        {
          id: 2,
          title: "阻塞意图",
          state: "blocked",
          attempts: 3,
          last_error: "目标 WAF 返回 403",
          updated_at: at(-HOUR),
        },
        {id: 3, title: "陈旧检查点意图", state: "open", attempts: 0, last_error: "", updated_at: at(-HOUR)},
      ],
      checkpoints: [
        {
          intent_id: 2,
          revision: 4,
          checkpoint: {
            progress: "尝试绕过 WAF 失败",
            next_step: "",
            blockers: "需要更高权限的测试账号或白名单",
            evidence_ids: [101, 999],
          },
          updated_at: at(-30 * HOUR),
        },
        {
          intent_id: 3,
          revision: 1,
          checkpoint: {progress: "读取了配置", next_step: "检查配置文件中的密钥", blockers: "", evidence_ids: [101]},
          updated_at: at(-30 * HOUR),
        },
      ],
      open_goals: [{id: 10, title: "证明注入", state: "open"}],
      follow_ups: [
        {id: 301, question: "管理后台是否也存在同样参数拼接？", next_step: "检查 /admin/search", state: "pending", intent_id: 1},
        {id: 302, question: "已解决的问题", next_step: "无", state: "resolved", intent_id: 1},
        {id: 303, question: "已派发未回答", next_step: "核对上传接口", state: "dispatched", intent_id: 2},
      ],
    }),
    NOW,
  );

  assert.equal(report.verdict, "gaps_found");
  assert.equal(report.stalled, false);
  const codes = report.gaps.map((g) => g.code);
  assert.ok(codes.includes("intent_active_without_checkpoint"));
  assert.ok(codes.includes("checkpoint_stale"));
  assert.ok(codes.includes("blocked_checkpoint"));
  assert.ok(codes.includes("checkpoint_evidence_missing"));
  assert.ok(codes.includes("intent_active_with_last_error"));
  assert.ok(codes.includes("follow_up_unanswered"));

  // 缺检查点：high
  const missing = report.gaps.find((g) => g.code === "intent_active_without_checkpoint")!;
  assert.equal(missing.severity, "high");
  assert.equal(missing.intent_id, 1);
  // 引用不存在的证据 999
  const ev = report.gaps.find((g) => g.code === "checkpoint_evidence_missing")!;
  assert.ok(ev.detail.includes("999"));
  assert.ok(!ev.detail.includes("101"));
  // 陈旧检查点仅在 2、3 上各一次
  assert.equal(report.gaps.filter((g) => g.code === "checkpoint_stale").length, 2);
  assert.equal(report.summary.stale_checkpoints, 2);
  assert.equal(report.summary.blocked_intents, 1);
  assert.equal(report.summary.pending_follow_ups, 2);
  assert.equal(report.summary.open_goals, 1);
  assert.equal(report.summary.without_checkpoint, 1);
  assert.equal(report.summary.with_checkpoint, 2);
  assert.equal(report.summary.gaps_high, 1);
  assert.ok(report.summary.gaps_medium >= 4);
  assert.equal(report.summary.gaps_low, 1);

  // 续作队列按优先级：阻塞意图 2（40+15+15+10+10+5+跟进 3=98）> 缺检查点意图 1（40+25+3=68）> 意图 3（40+15=55）
  assert.deepEqual(
    report.resume_queue.map((r) => r.intent_id),
    [2, 1, 3],
  );
  assert.equal(report.resume_queue[0]!.priority, 98);
  assert.ok(report.resume_queue[0]!.blockers.includes("白名单"));
  assert.equal(report.resume_queue.find((r) => r.intent_id === 3)!.next_step, "检查配置文件中的密钥");
  assert.ok(report.limits.some((l) => l.includes("默认 24 小时")));
});

test("停滞判定：活跃意图有检查点但既无 next_step 也无 blockers → stalled", () => {
  const report = buildTaskHandoffReport(
    baseInput({
      intents: [{id: 1, title: "停滞意图", state: "running", attempts: 2, last_error: "", updated_at: at(-HOUR)}],
      checkpoints: [
        {intent_id: 1, revision: 3, checkpoint: {progress: "刚读完文档，还没决定下一步"}, updated_at: at(-HOUR)},
      ],
    }),
    NOW,
  );

  assert.equal(report.verdict, "stalled");
  assert.equal(report.stalled, true);
  const gap = report.gaps.find((g) => g.code === "intent_active_without_next_step")!;
  assert.equal(gap.severity, "high");
  assert.ok(report.recommendations.some((r) => r.includes("停滞风险")));
  assert.ok(report.handoff_brief.some((l) => l.includes("下一步：缺失")));
});

test("终态任务即使无下一步也不判停滞；阻塞意图有 blockers 时不算无下一步", () => {
  const terminal = buildTaskHandoffReport(
    baseInput({
      task: {id: 8, name: "已结束任务", status: "done", paused: false, updated_at: at(-HOUR)},
      intents: [{id: 1, title: "残留意图", state: "running", attempts: 0, updated_at: at(-HOUR)}],
      checkpoints: [{intent_id: 1, revision: 1, checkpoint: {progress: "记录"}, updated_at: at(-HOUR)}],
    }),
    NOW,
  );
  assert.equal(terminal.stalled, false);
  assert.equal(terminal.verdict, "gaps_found");

  const blockedOnly = buildTaskHandoffReport(
    baseInput({
      intents: [{id: 1, title: "等待授权", state: "running", attempts: 0, updated_at: at(-HOUR)}],
      checkpoints: [
        {intent_id: 1, revision: 1, checkpoint: {progress: "已确认需要账号", blockers: "等待测试账号下发"}, updated_at: at(-HOUR)},
      ],
    }),
    NOW,
  );
  assert.equal(blockedOnly.stalled, false);
  assert.ok(!blockedOnly.gaps.some((g) => g.code === "intent_active_without_next_step"));
});

test("已完成意图缺检查点记低优先缺口；完成状态集合覆盖 done/stopped/exhausted/failed", () => {
  const report = buildTaskHandoffReport(
    baseInput({
      intents: [
        {id: 1, title: "完成无检查点", state: "done", updated_at: at(-HOUR)},
        {id: 2, title: "停止有检查点", state: "stopped", updated_at: at(-HOUR)},
        {id: 3, title: "耗尽无检查点", state: "exhausted", updated_at: at(-HOUR)},
      ],
      checkpoints: [{intent_id: 2, revision: 1, checkpoint: {progress: "已停止", next_step: "", blockers: ""}, updated_at: at(-HOUR)}],
    }),
    NOW,
  );
  assert.equal(report.summary.active_intents, 0);
  assert.equal(report.summary.completed_intents, 3);
  const lows = report.gaps.filter((g) => g.code === "completed_intent_without_outcome");
  assert.deepEqual(lows.map((g) => g.intent_id), [1, 3]);
  assert.ok(lows.every((g) => g.severity === "low"));
  assert.equal(report.resume_queue.length, 0);
  assert.equal(report.verdict, "gaps_found");
});

test("里程碑断言：声称完成无证据 → high；无主/负责意图已结束 → medium；有证据不报", () => {
  const report = buildTaskHandoffReport(
    baseInput({
      intents: [
        {id: 1, title: "已完成意图", state: "done", updated_at: at(-HOUR)},
        {id: 2, title: "活跃意图", state: "running", updated_at: at(-HOUR)},
      ],
      checkpoints: [freshCheckpoint(2)],
      milestones: [
        {id: "m1", title: "拿到首个管理员会话", status: "done", claimed_complete: true, evidence_ids: []},
        {id: "m2", title: "已证实的里程碑", status: "completed", evidence_ids: [101]},
        {id: "m3", title: "无主里程碑", status: "pending"},
        {id: "m4", title: "负责意图已结束", status: "open", intent_id: 1},
        {id: "m5", title: "负责意图活跃", status: "open", intent_id: 2},
        {id: "m6", title: "负责人不存在", status: "open", intent_id: 404},
      ],
    }),
    NOW,
  );

  const byMs = (id: string) => report.gaps.filter((g) => g.milestone_id === id).map((g) => g.code);
  assert.deepEqual(byMs("m1"), ["milestone_claimed_without_evidence"]);
  assert.equal(report.gaps.find((g) => g.code === "milestone_claimed_without_evidence")!.severity, "high");
  assert.deepEqual(byMs("m2"), []);
  assert.deepEqual(byMs("m3"), ["milestone_without_owner"]);
  assert.deepEqual(byMs("m4"), ["milestone_owner_not_active"]);
  assert.deepEqual(byMs("m5"), []);
  assert.deepEqual(byMs("m6"), ["milestone_without_owner"]);
  assert.equal(report.summary.milestones_total, 6);
  assert.equal(report.summary.milestones_unverified, 1);
});

test("陈旧阈值可调：同一检查点 30 小时前，stale_hours=48 时不报陈旧", () => {
  const input = baseInput({
    intents: [{id: 1, title: "长任务意图", state: "running", updated_at: at(-31 * HOUR)}],
    checkpoints: [
      {
        intent_id: 1,
        revision: 2,
        checkpoint: {progress: "阶段进展", next_step: "继续验证", blockers: "", evidence_ids: [101]},
        updated_at: at(-30 * HOUR),
      },
    ],
    stale_hours: 48,
  });
  // 30 小时前 > 意图更新时间（31 小时前）且未超过 48 小时阈值 → 不陈旧
  const report = buildTaskHandoffReport(input, NOW);
  assert.ok(!report.gaps.some((g) => g.code === "checkpoint_stale"));
  assert.equal(report.summary.stale_checkpoints, 0);
  assert.equal(report.verdict, "ready_for_handoff");

  // 阈值 24 小时（默认）→ 陈旧
  const strict = buildTaskHandoffReport({...input, stale_hours: 24}, NOW);
  assert.ok(strict.gaps.some((g) => g.code === "checkpoint_stale"));
  assert.ok(strict.limits.some((l) => l.includes("默认 24 小时")));
});

test("检查点早于意图最近更新超过 5 分钟容差判陈旧，容差内不判", () => {
  const within = buildTaskHandoffReport(
    baseInput({
      intents: [{id: 1, title: "刚续作", state: "running", updated_at: at(-58 * 60 * 1000)}],
      checkpoints: [{intent_id: 1, revision: 1, checkpoint: {next_step: "继续验证"}, updated_at: at(-HOUR)}],
    }),
    NOW,
  );
  assert.ok(!within.gaps.some((g) => g.code === "checkpoint_stale"));

  const beyond = buildTaskHandoffReport(
    baseInput({
      intents: [{id: 1, title: "被外部续作", state: "running", updated_at: at(-10 * 60 * 1000)}],
      checkpoints: [{intent_id: 1, revision: 1, checkpoint: {next_step: "继续验证"}, updated_at: at(-HOUR)}],
    }),
    NOW,
  );
  assert.ok(beyond.gaps.some((g) => g.code === "checkpoint_stale"));
});

test("目标与跟进问题：无活跃意图的未完成目标报缺口；已有 resolution 或 met 的目标不计入", () => {
  const report = buildTaskHandoffReport(
    baseInput({
      intents: [{id: 1, title: "已结束", state: "done", updated_at: at(-HOUR)}],
      checkpoints: [{intent_id: 1, revision: 1, checkpoint: {progress: "完成"}, updated_at: at(-HOUR)}],
      open_goals: [
        {id: 10, title: "未完成目标 A", state: "open"},
        {id: 11, title: "已收口目标", state: "open", resolution: {outcome: "tested_negative", reason: "已测阴性"}},
        {id: 12, title: "已达成目标", state: "met"},
        {id: 13, title: "已放弃目标", state: "abandoned"},
      ],
    }),
    NOW,
  );
  assert.equal(report.summary.open_goals, 1);
  const gap = report.gaps.find((g) => g.code === "open_goal_without_active_intent")!;
  assert.equal(gap.ref, "task");
  assert.equal(gap.severity, "medium");

  const withActive = buildTaskHandoffReport(
    baseInput({
      intents: [{id: 1, title: "推进中", state: "running", updated_at: at(-HOUR)}],
      checkpoints: [freshCheckpoint(1)],
      open_goals: [{id: 10, title: "未完成目标 A", state: "open"}],
    }),
    NOW,
  );
  assert.ok(!withActive.gaps.some((g) => g.code === "open_goal_without_active_intent"));
  assert.equal(withActive.verdict, "ready_for_handoff");
});

test("未提供 valid_evidence_ids 时不做引用存在性校验；重复意图 id 去重", () => {
  const input = baseInput({
    intents: [
      {id: 1, title: "首次出现", state: "running", updated_at: at(-HOUR)},
      {id: 1, title: "重复条目", state: "done", updated_at: at(-HOUR)},
    ],
    checkpoints: [freshCheckpoint(1, {evidence_ids: [999, 1000]})],
  });
  delete (input as Partial<TaskHandoffInput>).valid_evidence_ids;
  const report = buildTaskHandoffReport(input, NOW);
  assert.equal(report.summary.intents_total, 1);
  assert.equal(report.resume_queue.length, 1);
  assert.ok(!report.gaps.some((g) => g.code === "checkpoint_evidence_missing"));

  const empty = buildTaskHandoffReport(
    baseInput({
      intents: [{id: 1, title: "空证据集", state: "running", updated_at: at(-HOUR)}],
      checkpoints: [freshCheckpoint(1)],
      valid_evidence_ids: [],
    }),
    NOW,
  );
  // valid_evidence_ids=[] 明确传入时，引用的 101 不在集合中 → 报缺口
  assert.ok(empty.gaps.some((g) => g.code === "checkpoint_evidence_missing"));
});

test("缺口输出上限与结构化字段完整（只读、无状态修改）", () => {
  const intents = Array.from({length: 130}, (_, i) => ({
    id: i + 1,
    title: `意图 ${i + 1}`,
    state: "running",
    attempts: 0,
    updated_at: at(-HOUR),
  }));
  const input = baseInput({intents});
  const snapshot = JSON.stringify(input);
  const report = buildTaskHandoffReport(input, NOW);
  assert.equal(report.gaps.length, HANDOFF_GAP_OUTPUT_LIMIT);
  assert.equal(report.summary.without_checkpoint, 130);
  assert.equal(report.gaps[0]!.severity, "high");
  assert.equal(JSON.stringify(input), snapshot);
  // 输入相同则输出确定
  assert.deepEqual(buildTaskHandoffReport(input, NOW), report);
  // brief 只列前 5 条续作项 + 前 4 条优先缺口
  assert.ok(report.handoff_brief.filter((l) => l.startsWith("- 意图 #")).length === 5);
  assert.ok(report.handoff_brief.some((l) => l.includes("不构成新的执行授权")));
});
