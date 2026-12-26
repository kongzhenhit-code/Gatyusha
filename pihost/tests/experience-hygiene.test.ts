import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildExperienceHygieneReport,
  EXPERIENCE_HYGIENE_OUTPUT_LIMIT,
  type ExperienceEntryInput,
} from "../src/domains/tasks/experience-hygiene.ts";

const NOW = Date.parse("2026-12-27T00:00:00Z");
const at = (offsetMs: number) => new Date(NOW + offsetMs).toISOString();
const HOUR = 3_600_000;

const baseEntry = (over: Partial<ExperienceEntryInput> = {}): ExperienceEntryInput => ({
  id: 1,
  title: "布尔盲注时间延迟验证法",
  scope: "application",
  state: "ready",
  revision: 1,
  prerequisites: "目标接口存在可比较的布尔条件分支，且响应耗时差异可稳定测量超过 3 倍",
  success_condition: "注入条件为真与为假时响应耗时差超过 3 倍并重复 3 次一致",
  failure_condition: "负载均衡导致耗时抖动无法区分，或 WAF 拦截 sleep 关键字",
  auth_context: "authenticated",
  expires_at: at(30 * 24 * HOUR),
  uses: [],
  ...over,
});

test("健康经验：负向反馈已驱动修订（revision 高于被反证版本）→ healthy，无缺口", () => {
  const input = [
    baseEntry({
      id: 1,
      revision: 3,
      uses: [
        {outcome: "helpful", entry_revision: 3, task_id: 2},
        {outcome: "helpful", entry_revision: 3, task_id: 3},
        {outcome: "contradicted", entry_revision: 2, task_id: 1},
      ],
    }),
  ];
  const snapshot = JSON.stringify(input);
  const r = buildExperienceHygieneReport(input, NOW);
  assert.equal(r.verdict, "healthy");
  assert.equal(r.summary.entries_total, 1);
  assert.equal(r.summary.ready, 1);
  assert.equal(r.summary.contradicted, 1);
  assert.equal(r.summary.helpful, 2);
  assert.equal(r.summary.flagged, 0);
  assert.equal(r.summary.responsive_revisions, 1);
  assert.deepEqual(r.items[0]!.flags, []);
  assert.equal(r.items[0]!.action, "ok");
  assert.equal(r.items[0]!.revised_after_contradiction, true);
  assert.ok(r.recommendations.some((x) => x.includes("反向修订通道有效")));
  assert.equal(JSON.stringify(input), snapshot);
});

test("被反证后未修订仍可用 → high 缺口 + action=revise + needs_review", () => {
  const r = buildExperienceHygieneReport(
    [
      baseEntry({
        id: 7,
        revision: 2,
        uses: [
          {outcome: "contradicted", entry_revision: 2, task_id: 1},
          {outcome: "helpful", entry_revision: 1, task_id: 1},
        ],
      }),
    ],
    NOW,
  );
  assert.equal(r.verdict, "needs_review");
  const item = r.items[0]!;
  assert.equal(item.action, "revise");
  const gap = item.flags.find((f) => f.code === "contradicted_after_use_unrevised")!;
  assert.equal(gap.severity, "high");
  assert.ok(gap.detail.includes("含当前 revision"));
  assert.ok(gap.recommendation.includes("反向修订"));
  assert.ok(r.recommendations.some((x) => x.includes("有 1 个高优先问题")));
  assert.equal(r.summary.high, 1);
  // revision 2 不触发 never_revised（仅 revision<=1）
  assert.ok(!item.flags.some((f) => f.code === "never_revised_with_negative_use"));
});

test("只增不改 + not_applicable 占主导：revision=1 且负向反馈 → 两个 medium 缺口", () => {
  const r = buildExperienceHygieneReport(
    [
      baseEntry({
        id: 8,
        state: "candidate",
        revision: 1,
        uses: [
          {outcome: "not_applicable", entry_revision: 1},
          {outcome: "not_applicable", entry_revision: 1},
          {outcome: "unassessed", entry_revision: 1},
        ],
      }),
      baseEntry({
        id: 9,
        revision: 1,
        uses: [
          {outcome: "not_applicable", entry_revision: 1},
          {outcome: "helpful", entry_revision: 1},
          {outcome: "helpful", entry_revision: 1},
          {outcome: "helpful", entry_revision: 1},
        ],
      }),
    ],
    NOW,
  );
  const e8 = r.items.find((i) => i.entry_id === 8)!;
  assert.ok(e8.flags.some((f) => f.code === "never_revised_with_negative_use" && f.severity === "medium"));
  const dom = e8.flags.find((f) => f.code === "not_applicable_dominant")!;
  assert.equal(dom.severity, "medium");
  assert.ok(dom.detail.includes("2 次 not_applicable"));
  assert.equal(e8.action, "review");
  // 1/4 = 0.25 不触发 not_applicable_dominant；confirm 但无 contradicted
  const e9 = r.items.find((i) => i.entry_id === 9)!;
  assert.ok(!e9.flags.some((f) => f.code === "not_applicable_dominant"));
  assert.equal(r.summary.not_applicable, 3);
  assert.equal(r.summary.candidate, 1);
  assert.equal(r.summary.ready, 1);
});

test("适用条件缺失/占位：prerequisites、success_condition、failure_condition 分别标出", () => {
  const r = buildExperienceHygieneReport(
    [
      baseEntry({id: 1, prerequisites: "无", success_condition: "待补充", failure_condition: "", uses: [{outcome: "helpful", entry_revision: 1}]}),
      baseEntry({id: 2, prerequisites: "短", success_condition: "ok", failure_condition: "n/a", uses: [{outcome: "helpful", entry_revision: 1}]}),
      baseEntry({id: 3, prerequisites: "需要已登录且具备目标接口访问权限，并存在可比较的布尔条件分支", uses: [{outcome: "helpful", entry_revision: 1}]}),
    ],
    NOW,
  );
  const e1 = r.items.find((i) => i.entry_id === 1)!;
  const gap = e1.flags.find((f) => f.code === "missing_applicability_conditions")!;
  assert.ok(gap.detail.includes("prerequisites"));
  assert.ok(gap.detail.includes("success_condition"));
  assert.ok(gap.detail.includes("failure_condition"));
  const e2 = r.items.find((i) => i.entry_id === 2)!;
  assert.ok(e2.flags.some((f) => f.code === "missing_applicability_conditions"));
  const e3 = r.items.find((i) => i.entry_id === 3)!;
  assert.ok(!e3.flags.some((f) => f.code === "missing_applicability_conditions"));
  assert.equal(e3.action, "ok");
});

test("general 范围证据不足与绝对化措辞、ready 无正验证、过期仍可用", () => {
  const r = buildExperienceHygieneReport(
    [
      baseEntry({id: 21, scope: "general", title: "总是可以绕过所有登录", uses: [{outcome: "inconclusive", entry_revision: 1}]}),
      baseEntry({id: 22, scope: "general", uses: [{outcome: "helpful", entry_revision: 1}, {outcome: "helpful", entry_revision: 1}]}),
      baseEntry({id: 23, state: "ready", uses: []}),
      baseEntry({id: 24, expires_at: at(-HOUR), uses: [{outcome: "helpful", entry_revision: 1}]}),
      baseEntry({id: 25, state: "disabled", uses: []}),
    ],
    NOW,
  );
  const e21 = r.items.find((i) => i.entry_id === 21)!;
  const over = e21.flags.find((f) => f.code === "overgeneralized_scope")!;
  assert.equal(over.severity, "low");
  assert.ok(over.detail.includes("绝对化表述"));
  // ready 且 helpful=0 → no_positive_validation
  assert.ok(e21.flags.some((f) => f.code === "no_positive_validation"));
  assert.equal(e21.action, "review");

  const e22 = r.items.find((i) => i.entry_id === 22)!;
  assert.ok(!e22.flags.some((f) => f.code === "overgeneralized_scope"));

  const e24 = r.items.find((i) => i.entry_id === 24)!;
  assert.equal(e24.action, "retire");
  assert.ok(e24.flags.some((f) => f.code === "expired_but_usable" && f.severity === "medium"));
  assert.ok(r.recommendations.some((x) => x.includes("逐条补齐适用条件")));

  // disabled 条目仍审计但不判 usable：expired 不触发
  const e25 = r.items.find((i) => i.entry_id === 25)!;
  assert.ok(!e25.flags.some((f) => f.code === "expired_but_usable"));
  assert.equal(r.summary.other_states, 1);
  assert.equal(r.summary.low >= 2, true);
});

test("排序、去重、输出上限与确定性", () => {
  const many: ExperienceEntryInput[] = Array.from({length: 120}, (_, i) =>
    baseEntry({
      id: i + 1,
      prerequisites: "无",
      uses: i === 0 ? [{outcome: "contradicted", entry_revision: 1}] : [{outcome: "helpful", entry_revision: 1}],
    }),
  );
  const r = buildExperienceHygieneReport([...many, baseEntry({id: 1, title: "重复"})], NOW);
  assert.equal(r.summary.entries_total, 120);
  assert.equal(r.items.length, EXPERIENCE_HYGIENE_OUTPUT_LIMIT);
  // 最高优先级：id=1（high + medium）排最前
  assert.equal(r.items[0]!.entry_id, 1);
  assert.equal(r.items[0]!.action, "revise");
  assert.equal(r.summary.high, 1);
  assert.ok(r.summary.medium >= 120);
  assert.deepEqual(buildExperienceHygieneReport(many, NOW), buildExperienceHygieneReport(many, NOW));

  const empty = buildExperienceHygieneReport([], NOW);
  assert.equal(empty.verdict, "empty");
  assert.ok(empty.recommendations.some((x) => x.includes("没有可审计的经验条目")));
  assert.ok(empty.recommendations.some((x) => x.includes("不修改经验条目状态")));
  assert.ok(empty.limits.some((l) => l.includes("不读取任务正文")));
});
