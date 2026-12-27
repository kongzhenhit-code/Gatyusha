import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildExperienceHygieneReport,
  type ExperienceEntryInput,
} from "../src/domains/tasks/experience-hygiene.ts";

const NOW = Date.parse("2026-12-27T12:00:00Z");
const HOUR = 3_600_000;
const at = (offsetMs: number) => new Date(NOW + offsetMs).toISOString();
const POLICY = NOW - 24 * HOUR;

const baseEntry = (over: Partial<ExperienceEntryInput> = {}): ExperienceEntryInput => ({
  id: 1,
  title: "退款审批前核对当期政策版本",
  scope: "application",
  state: "ready",
  revision: 1,
  prerequisites: "目标接口存在可重放的退款审批流程，且当前政策版本可查询",
  success_condition: "重复 3 次审批均按当期政策执行并给出可核对的版本号",
  failure_condition: "政策已变更但条目未更新或未重新验证时，不得直接复用",
  auth_context: "authenticated",
  created_at: at(-72 * HOUR),
  updated_at: at(-72 * HOUR),
  expires_at: at(60 * 24 * HOUR),
  uses: [],
  ...over,
});

test("政策变更后条目未更新且无新的 helpful 验证 → stale_after_policy_change（medium）+ review", () => {
  const r = buildExperienceHygieneReport(
    [
      baseEntry({ id: 1, uses: [{ outcome: "helpful", entry_revision: 1, task_id: 5, finished_at: at(-48 * HOUR) }] }),
      baseEntry({ id: 2, updated_at: undefined, created_at: at(-96 * HOUR) }),
    ],
    NOW,
    100,
    POLICY,
  );
  assert.equal(r.summary.stale_after_policy, 2);
  assert.equal(r.verdict, "needs_review");
  for (const item of r.items) {
    const flag = item.flags.find((f) => f.code === "stale_after_policy_change");
    assert.ok(flag, `entry ${item.entry_id} should be flagged`);
    assert.equal(flag!.severity, "medium");
    assert.ok(flag!.detail.includes("policy_changed_at") && flag!.detail.includes("DejaVuBench") === false);
    assert.ok(flag!.recommendation.includes("DejaVuBench"));
    assert.equal(item.action, "review");
  }
  assert.ok(r.recommendations.some((x) => x.includes("政策变更后未更新")));
  assert.ok(r.limits.some((x) => x.includes("policy_changed_at")));
});

test("政策变更后已更新（updated_at >= policy_changed_at）或已重新取得 helpful 验证 → 不报 stale", () => {
  const r = buildExperienceHygieneReport(
    [
      baseEntry({ id: 11, updated_at: at(-HOUR), revision: 2 }),
      baseEntry({
        id: 12,
        uses: [{ outcome: "helpful", entry_revision: 1, task_id: 9, finished_at: at(-HOUR) }],
      }),
      // 旧修订号的 helpful 记录不算重新验证当前修订
      baseEntry({
        id: 13,
        revision: 2,
        uses: [{ outcome: "helpful", entry_revision: 1, task_id: 9, finished_at: at(-HOUR) }],
      }),
    ],
    NOW,
    100,
    POLICY,
  );
  assert.equal(r.summary.stale_after_policy, 1);
  assert.equal(r.items.find((i) => i.entry_id === 11)!.flags.some((f) => f.code === "stale_after_policy_change"), false);
  assert.equal(r.items.find((i) => i.entry_id === 12)!.flags.some((f) => f.code === "stale_after_policy_change"), false);
  const flagged = r.items.find((i) => i.entry_id === 13)!;
  assert.ok(flagged.flags.some((f) => f.code === "stale_after_policy_change"));
});

test("未提供 policy_changed_at / 非可用状态 / 非法时间 → 不产生 stale 标记（兼容旧调用）", () => {
  const entry = baseEntry({
    id: 21,
    uses: [{ outcome: "helpful", entry_revision: 1, task_id: 7, finished_at: at(-HOUR) }],
  });
  const noPolicy = buildExperienceHygieneReport([entry], NOW);
  assert.equal(noPolicy.summary.stale_after_policy, 0);
  assert.equal(noPolicy.items[0]!.flags.some((f) => f.code === "stale_after_policy_change"), false);

  const disabled = buildExperienceHygieneReport(
    [baseEntry({ id: 22, state: "disabled" })],
    NOW,
    100,
    POLICY,
  );
  assert.equal(disabled.summary.stale_after_policy, 0);

  const badPolicy = buildExperienceHygieneReport([entry], NOW, 100, Number.NaN);
  assert.equal(badPolicy.summary.stale_after_policy, 0);
  assert.equal(badPolicy.verdict, "healthy");
});
