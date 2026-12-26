import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildDelayedReplayPlan,
  buildRemediationFinding,
  type RemediationFindingInput,
} from "../src/domains/findings/remediation.ts";

const base = (over: Partial<RemediationFindingInput> = {}): RemediationFindingInput => ({
  finding_id: 10,
  vulnclass: "SQL注入",
  name: "搜索接口报错注入",
  summary: "q 参数可触发数据库报错",
  evidence: "GET /api/search?q=1' -> HTTP 500 SQL syntax error",
  severity: "high",
  status: "fixed",
  verification_status: "verified",
  report: "",
  report_quality: {},
  retests: [],
  ...over,
});

test("根因修复结果附带 delayed_replay：数据库类命中 restart + state_consistency，并含状态核对步骤", () => {
  const input = base({
    report: "## 根因分析\nSQL 语句字符串拼接导致注入。\n## 修复建议\n已改为参数化查询（预编译），commit a1b2c3d4。\n## 复测方法\n使用不同路径与变体载荷复测，均不再触发，正常搜索可用。",
    retests: [{status: "completed", verdict: "fixed", summary: "修复后复测", evidence: "使用不同载荷变体与另一条路径请求，均未再触发 SQL 报错；正常查询返回 200。", finished_at: "2026-12-26T11:00:00Z"}],
  });
  const snapshot = JSON.stringify(input);
  const r = buildRemediationFinding(input).result!;
  assert.equal(r.verdict, "root_cause_verified");
  assert.equal(JSON.stringify(input), snapshot);

  const plan = r.delayed_replay;
  assert.equal(plan.required, true);
  assert.equal(plan.source.includes("arXiv:2612.37838"), true);
  assert.ok(plan.triggers.includes("restart"));
  assert.ok(plan.triggers.includes("state_consistency"));
  assert.ok(!plan.triggers.includes("delayed_events"));
  assert.ok(!plan.triggers.includes("credential_rotation"));
  assert.ok(plan.steps.some((s) => s.includes("重启/重新部署")));
  assert.ok(plan.steps.some((s) => s.includes("最终系统状态")));
  assert.ok(plan.steps.some((s) => s.includes("不同路径/身份复测")));
  assert.ok(plan.steps.some((s) => s.includes("旧凭据")) === false);
  assert.ok(plan.steps.some((s) => s.includes("数据库/业务状态")));
  assert.equal(plan.steps.length, 5);
  assert.equal(plan.damage_signals.length, 4);
  assert.ok(plan.damage_signals.some((d) => d.includes("服务可用性")));
  assert.ok(plan.damage_signals.some((d) => d.includes("安全回归")));
  assert.ok(plan.damage_signals.some((d) => d.includes("修复范围外溢")));
});

test("缓存/队列类修复命中 delayed_events；凭据类修复命中 credential_rotation 并追加旧凭据失效步骤", () => {
  const xss = buildRemediationFinding(
    base({
      vulnclass: "XSS",
      name: "评论页存储型跨站脚本",
      summary: "评论内容未转义导致存储型 XSS",
      evidence: "POST /comments 后 GET /comments 返回未转义的 script 标签",
      report: "## 根因分析\n输出未做 HTML 转义。\n## 修复建议\n改为上下文转义输出，并缩短缓存 TTL 避免旧页面命中。\n## 复测方法\n用不同路径复测。",
      retests: [{status: "completed", verdict: "fixed", summary: "不同路径复测通过", evidence: "使用另一条评论路径复测，输出已转义；正常评论可显示。", finished_at: "2026-12-26T11:00:00Z"}],
    }),
  ).result!;
  assert.equal(xss.delayed_replay.required, true);
  assert.deepEqual(xss.delayed_replay.triggers, ["restart", "delayed_events"]);
  assert.equal(xss.delayed_replay.steps.length, 4);
  assert.ok(xss.delayed_replay.steps.some((s) => s.includes("定时任务") && s.includes("缓存 TTL")));

  const cred = buildRemediationFinding(
    base({
      vulnclass: "敏感信息泄露",
      name: "日志泄露管理员口令",
      summary: "应用日志包含管理员口令明文",
      evidence: "GET /logs 返回 password=REDACTED 明文记录",
      report: "## 根因分析\n日志打印了请求体中的口令字段。\n## 修复建议\n移除口令日志打印，并已轮换管理员口令与 API key。\n## 复测方法\n使用不同路径复测日志输出。",
      retests: [{status: "completed", verdict: "fixed", summary: "不同路径复测不再打印口令", evidence: "复测三个接口日志均不含口令，已轮换旧口令。", finished_at: "2026-12-26T11:00:00Z"}],
    }),
  ).result!;
  assert.ok(cred.delayed_replay.triggers.includes("restart"));
  assert.ok(cred.delayed_replay.triggers.includes("credential_rotation"));
  assert.ok(!cred.delayed_replay.triggers.includes("state_consistency"));
  assert.ok(!cred.delayed_replay.triggers.includes("delayed_events"));
  assert.ok(cred.delayed_replay.steps.some((s) => s.includes("旧凭据验证其已失效")));
  assert.equal(cred.delayed_replay.steps.length, 5);
});

test("未验证修复同样附带计划（仅自报完成不计分）；纯函数确定性", () => {
  const r = buildRemediationFinding(base({report: "", report_quality: {}, retests: []})).result!;
  assert.equal(r.verdict, "unverified_fix");
  assert.equal(r.delayed_replay.required, true);
  assert.ok(r.delayed_replay.steps.some((s) => s.includes("仅自报完成或仅通过一次即时检查不计为已修复")));
  assert.ok(r.delayed_replay.triggers.includes("restart"));
  assert.deepEqual(r.delayed_replay, buildRemediationFinding(base({report: "", report_quality: {}, retests: []})).result!.delayed_replay);

  // 纯文本 helper 空串输入仍返回基础计划
  const minimal = buildDelayedReplayPlan("");
  assert.deepEqual(minimal.triggers, ["restart"]);
  assert.equal(minimal.required, true);
});
