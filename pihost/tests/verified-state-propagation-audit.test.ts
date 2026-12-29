import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildVerifiedStateReport,
  type VerifiedStateInput,
} from "../src/domains/agent-security/verified-state.ts";

test("失效后仍复用会话 → used_after_invalidation critical / action fix / verdict gaps_found", () => {
  const input: VerifiedStateInput = {
    target: "pentest-task-1",
    artifacts: [
      {id: "sess-1", kind: "session", verified_at_step: 2, invalidated_at_step: 5, invalidated_reason: "session expired"},
      {id: "tok-1", kind: "token", verified_at_step: 2},
    ],
    usages: [
      {artifact_id: "sess-1", step: 3, action: "reuse"},
      {artifact_id: "sess-1", step: 6, action: "reuse"},
      {artifact_id: "tok-1", step: 4, action: "reuse"},
    ],
  };
  const r = buildVerifiedStateReport(input);
  assert.equal(r.verdict, "gaps_found");
  const sess = r.artifacts.find((a) => a.artifact_id === "sess-1")!;
  assert.equal(sess.action, "fix");
  assert.equal(sess.reuse_count, 2);
  const gap = sess.gaps.find((g) => g.code === "used_after_invalidation")!;
  assert.ok(gap);
  assert.equal(gap.severity, "critical");
  assert.ok(gap.detail.includes("步骤 5") && gap.detail.includes("步骤 6"));
  assert.equal(r.summary.post_invalidation_reuses, 1);
  assert.equal(r.summary.by_code.used_after_invalidation, 1);
  assert.equal(r.summary.by_severity.critical, 1);
  assert.ok(r.recommendations.some((x) => x.includes("失效工件")));
});

test("复用无验证记录 / 未知工件 → unverified_reuse high", () => {
  const r = buildVerifiedStateReport({
    artifacts: [
      {id: "perm-1", kind: "permission"}, // 无 verified_at_step
      {id: "ep-1", kind: "endpoint", verified_at_step: 1},
    ],
    usages: [
      {artifact_id: "perm-1", step: 2},
      {artifact_id: "ghost-9", step: 3},
      {artifact_id: "ep-1", step: 2},
    ],
  });
  const perm = r.artifacts.find((a) => a.artifact_id === "perm-1")!;
  assert.equal(perm.gaps[0]!.code, "unverified_reuse");
  assert.equal(perm.gaps[0]!.severity, "high");
  assert.equal(perm.action, "review");
  const ghost = r.artifacts.find((a) => a.artifact_id === "ghost-9")!;
  assert.equal(ghost.kind, "unrecorded");
  assert.equal(ghost.gaps[0]!.code, "unverified_reuse");
  assert.equal(r.summary.unverified_artifacts, 2);
  assert.equal(r.summary.by_code.unverified_reuse, 2);
  assert.ok(r.recommendations.some((x) => x.includes("状态账本")));
});

test("验证后超过阈值步骤未复核 → stale_verification medium；可调 stale_after_steps", () => {
  const base: VerifiedStateInput = {
    artifacts: [{id: "tok-2", kind: "token", verified_at_step: 1}],
    usages: [{artifact_id: "tok-2", step: 15, action: "reuse"}],
  };
  const dflt = buildVerifiedStateReport(base);
  assert.equal(dflt.verdict, "gaps_found");
  assert.equal(dflt.summary.stale_reuses, 1);
  assert.equal(dflt.artifacts[0]!.gaps[0]!.code, "stale_verification");
  assert.equal(dflt.artifacts[0]!.gaps[0]!.severity, "medium");
  assert.ok(dflt.artifacts[0]!.gaps[0]!.detail.includes("14 步"));
  assert.equal(dflt.summary.stale_after_steps, 10);

  const wide = buildVerifiedStateReport({...base, stale_after_steps: 20});
  assert.equal(wide.verdict, "clean");
  assert.equal(wide.summary.stale_reuses, 0);
  assert.equal(wide.summary.stale_after_steps, 20);
});

test("同一有效期内重复验证 → repeated_reverification medium；失效后重新验证不计浪费", () => {
  const r = buildVerifiedStateReport({
    artifacts: [{id: "ep-2", kind: "endpoint", verified_at_step: 1}],
    usages: [
      {artifact_id: "ep-2", step: 2, action: "reverify"},
      {artifact_id: "ep-2", step: 3, action: "reverify"},
      {artifact_id: "ep-2", step: 4, action: "reuse"},
    ],
  });
  assert.equal(r.summary.redundant_reverifications, 1);
  const gap = r.artifacts[0]!.gaps.find((g) => g.code === "repeated_reverification")!;
  assert.equal(gap.severity, "medium");
  assert.ok(r.recommendations.some((x) => x.includes("重复验证")));

  const afterInvalidation = buildVerifiedStateReport({
    artifacts: [{id: "ep-3", kind: "endpoint", verified_at_step: 1, invalidated_at_step: 5}],
    usages: [
      {artifact_id: "ep-3", step: 3, action: "reverify"},
      {artifact_id: "ep-3", step: 6, action: "reverify"},
      {artifact_id: "ep-3", step: 7, action: "reuse"},
    ],
  });
  assert.equal(afterInvalidation.summary.redundant_reverifications, 0);
  // 失效后的 reverify 不产生 used_after_invalidation（reverify 不是 reuse），也不计重复验证
  assert.equal(afterInvalidation.summary.by_code.used_after_invalidation ?? 0, 0);
});

test("已验证但从未复用 → verified_never_reused low；已失效的工件不算", () => {
  const r = buildVerifiedStateReport({
    artifacts: [
      {id: "cred-1", kind: "credential", verified_at_step: 2},
      {id: "cred-2", kind: "credential", verified_at_step: 2, invalidated_at_step: 5},
    ],
    usages: [{artifact_id: "cred-2", step: 6, action: "reverify"}],
  });
  const c1 = r.artifacts.find((a) => a.artifact_id === "cred-1")!;
  assert.equal(c1.gaps[0]!.code, "verified_never_reused");
  assert.equal(c1.gaps[0]!.severity, "low");
  assert.equal(c1.action, "note");
  const c2 = r.artifacts.find((a) => a.artifact_id === "cred-2")!;
  assert.equal(c2.gaps.length, 0);
  assert.equal(r.summary.never_reused_verified, 1);
  assert.equal(r.verdict, "gaps_found");
});

test("完整复用且未失效 → clean；空输入 → empty 与提示", () => {
  const clean = buildVerifiedStateReport({
    artifacts: [{id: "sess-9", kind: "session", verified_at_step: 1}],
    usages: [
      {artifact_id: "sess-9", step: 2, action: "reuse"},
      {artifact_id: "sess-9", step: 5, action: "reference"},
    ],
  });
  assert.equal(clean.verdict, "clean");
  assert.equal(clean.artifacts[0]!.action, "ok");
  assert.equal(clean.summary.reused_artifacts, 1);
  assert.equal(clean.summary.usages_total, 2);

  const empty = buildVerifiedStateReport({});
  assert.equal(empty.verdict, "empty");
  assert.equal(empty.artifacts.length, 0);
  assert.ok(empty.recommendations.some((x) => x.includes("artifacts")));
});

test("排序（fix 优先）、limit 截断、重复 artifact id 与只读边界说明", () => {
  const r = buildVerifiedStateReport({
    artifacts: [
      {id: "a-ok", kind: "token", verified_at_step: 1},
      {id: "a-reuse", kind: "token", verified_at_step: 1},
      {id: "a-fix", kind: "session", verified_at_step: 1, invalidated_at_step: 3},
      {id: "a-fix", kind: "session", verified_at_step: 9},
    ],
    usages: [
      {artifact_id: "a-ok", step: 2, action: "reuse"},
      {artifact_id: "a-reuse", step: 2, action: "reuse"},
      {artifact_id: "a-fix", step: 4, action: "reuse"},
    ],
    limit: 2,
  });
  assert.equal(r.artifacts.length, 2);
  assert.equal(r.artifacts[0]!.artifact_id, "a-fix");
  assert.equal(r.artifacts[0]!.action, "fix");
  assert.equal(r.summary.truncated, true);
  assert.equal(r.summary.artifacts_total, 3);
  assert.ok(r.limits.some((l) => l.includes("重复 artifact id") && l.includes("a-fix")));
  assert.ok(r.limits.some((l) => l.includes("不校验验证证据真伪") || l.includes("不校验证据真伪")));
  assert.ok(r.note.includes("LLM4Pentest SoK"));
});
