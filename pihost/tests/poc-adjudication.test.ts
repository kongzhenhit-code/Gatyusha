import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ADJUDICATION_OUTPUT_LIMIT,
  buildAdjudicationReport,
  rootCauseSignature,
  type AdjudicationFindingInput,
} from "../src/domains/findings/adjudication.ts";

const reportWithRootCause = (rootCause: string) => [
  "## 复现条件",
  "普通用户登录态。",
  "## 证据",
  "GET /api/search?q=1' -> HTTP/1.1 500 Internal Server Error。",
  "## 根因分析",
  rootCause,
  "## 修复建议",
  "参数化查询。",
].join("\n");

const baseFinding = (over: Partial<AdjudicationFindingInput> = {}): AdjudicationFindingInput => ({
  finding_id: 1,
  vulnclass: "SQL注入",
  name: "搜索接口报错注入",
  summary: "q 参数拼接导致报错注入",
  severity: "high",
  status: "confirmed",
  verification_status: "verified",
  evidence_version: 3,
  report: reportWithRootCause("q 参数被字符串直接拼接进 SQL 语句，未做参数化处理，导致数据库报错并泄露查询结构。"),
  bindings: [
    {role: "baseline", method: "get", url: "https://target.example/api/search?q=hello", status: 200, resp_hash: "aaaaaaaaaaaaaaaa1111", resp_len: 1200},
    {role: "proof", method: "get", url: "https://target.example/api/search?q=1%27", status: 500, resp_hash: "bbbbbbbbbbbbbbbb2222", resp_len: 860},
  ],
  ...over,
});

test("就绪：有根因、proof 回放流量与 baseline 对照 → 生成判定输入包（不含 PoC 源码/载荷/自报置信度）", () => {
  const input = {findings: [baseFinding()]};
  const snapshot = JSON.stringify(input);
  const r = buildAdjudicationReport(input);

  assert.equal(r.verdict, "ready_for_adjudication");
  assert.deepEqual(r.summary, {
    findings_total: 1,
    findings_excluded: 0,
    ready: 1,
    needs_inputs: 0,
    merge_duplicate: 0,
    judge_packets: 1,
    groups_total: 1,
    duplicate_findings: 0,
    gaps_high: 0,
    gaps_medium: 0,
    gaps_low: 0,
  });
  const item = r.items[0]!;
  assert.equal(item.verdict, "ready_for_adjudication");
  assert.equal(item.primary, true);
  assert.equal(item.duplicate_of, null);
  assert.equal(item.endpoint, "GET /api/search");
  assert.deepEqual(item.gaps, []);
  assert.equal(item.replay_steps.length, 5);
  assert.ok(item.replay_steps[1]!.includes("proof/verification 绑定流量 1 条"));
  assert.ok(item.replay_steps[2]!.includes("baseline 绑定 1 条"));
  assert.ok(item.fresh_environment.some((e) => e.includes("只读类")));

  const packet = item.judge_packet!;
  assert.equal(packet.finding_id, 1);
  assert.ok(packet.root_cause.includes("参数化"));
  assert.equal(packet.replay_observations.length, 1);
  assert.ok(packet.replay_observations[0]!.includes("status=500"));
  assert.ok(packet.replay_observations[0]!.includes("resp_hash=bbbbbbbbbbbb"));
  assert.ok(packet.replay_observations[0]!.includes("resp_len=860"));
  assert.equal(packet.baseline_observations.length, 1);
  assert.ok(packet.baseline_observations[0]!.includes("status=200"));
  assert.ok(packet.excluded_inputs.includes("poc_source"));
  assert.ok(packet.excluded_inputs.includes("raw_request_payload"));
  assert.ok(packet.excluded_inputs.includes("model_self_confidence"));
  assert.ok(packet.instruction.includes("abstain"));
  assert.equal(packet.binding_metadata.length, 2);
  assert.equal(r.judge_contract.decisions.length, 4);
  assert.ok(r.judge_contract.must_not_see.some((x) => x.includes("poc_source")));
  assert.ok(r.judge_contract.dedupe_rule.includes("根因操作"));
  assert.ok(r.recommendations.some((x) => x.includes("所有主发现均有根因")));
  assert.equal(JSON.stringify(input), snapshot, "纯函数不得修改输入");
  assert.deepEqual(buildAdjudicationReport(input), r, "输出确定");
});

test("根因分析缺失或占位 → missing_root_cause（high）、needs_inputs、不生成判定包", () => {
  const placeholder = buildAdjudicationReport({
    findings: [baseFinding({report: "## 复现条件\n普通用户\n## 根因分析\n待补充\n## 修复建议\n参数化"})],
  });
  assert.equal(placeholder.verdict, "needs_inputs");
  assert.equal(placeholder.summary.judge_packets, 0);
  const item = placeholder.items[0]!;
  assert.equal(item.verdict, "needs_inputs");
  assert.equal(item.judge_packet, null);
  const gap = item.gaps.find((g) => g.code === "missing_root_cause")!;
  assert.equal(gap.severity, "high");
  assert.ok(gap.recommendation.includes("根因分析"));

  const noSection = buildAdjudicationReport({findings: [baseFinding({report: "## 证据\n500 报错"})]});
  assert.ok(noSection.items[0]!.gaps.some((g) => g.code === "missing_root_cause"));
  assert.equal(noSection.items[0]!.judge_packet, null);

  // 显式 root_cause 可替代章节
  const explicit = buildAdjudicationReport({findings: [baseFinding({report: "", root_cause: "q 参数拼接进 SQL 查询字符串导致语法错误回显"})]});
  assert.equal(explicit.verdict, "ready_for_adjudication");
  assert.ok(explicit.items[0]!.judge_packet!.root_cause.includes("拼接进 SQL"));
});

test("缺 proof / baseline / 可观测元数据 → 对应缺口与回放步骤提示", () => {
  const r = buildAdjudicationReport({
    findings: [
      baseFinding({finding_id: 1, bindings: [{role: "baseline", method: "GET", url: "/api/search?q=hello", status: 200}]}),
      baseFinding({
        finding_id: 2,
        bindings: [{role: "proof", method: "GET", url: "/api/search?q=1'", status: 500}],
      }),
      baseFinding({finding_id: 3, bindings: []}),
      baseFinding({finding_id: 4, bindings: [{role: "proof", method: "GET", url: "/api/search?q=1'", resp_hash: "cccccccccccc"}]}),
    ],
  });
  const byId = (id: number) => r.items.find((i) => i.finding_id === id)!;
  // #1 缺 proof
  assert.ok(byId(1).gaps.some((g) => g.code === "missing_proof_binding" && g.severity === "high"));
  assert.ok(!byId(1).gaps.some((g) => g.code === "missing_baseline_binding"));
  assert.ok(byId(1).replay_steps[1]!.includes("缺少 proof"));
  // #2 缺 baseline，proof 有可观测元数据
  assert.ok(byId(2).gaps.some((g) => g.code === "missing_baseline_binding" && g.severity === "medium"));
  assert.ok(!byId(2).gaps.some((g) => g.code === "missing_replay_observation"));
  assert.ok(byId(2).replay_steps[2]!.includes("缺少 baseline"));
  // #3 同时缺 proof 与 baseline
  assert.ok(byId(3).gaps.some((g) => g.code === "missing_proof_binding"));
  assert.ok(byId(3).gaps.some((g) => g.code === "missing_baseline_binding"));
  // #4 proof 仅有 resp_hash 视为有可观测元数据；缺 baseline
  assert.ok(!byId(4).gaps.some((g) => g.code === "missing_replay_observation"));
  assert.ok(byId(4).gaps.some((g) => g.code === "missing_baseline_binding"));

  assert.equal(r.verdict, "needs_inputs");
  assert.ok(r.summary.gaps_high >= 2 && r.summary.gaps_medium >= 3);
  // 排序：needs_inputs 按高优先缺口数降序；#1 与 #3 同为 1 个高优先缺口时按 finding_id 升序
  assert.equal(r.items[0]!.finding_id, 1);
  assert.equal(r.items[1]!.finding_id, 3);

  // proof 绑定存在但没有任何 status/hash/len
  const blind = buildAdjudicationReport({
    findings: [baseFinding({bindings: [
      {role: "baseline", method: "GET", url: "/api/search?q=hello", status: 200, resp_hash: "aaaa"},
      {role: "proof", method: "GET", url: "/api/search?q=1'"},
    ]})],
  });
  assert.ok(blind.items[0]!.gaps.some((g) => g.code === "missing_replay_observation" && g.severity === "medium"));
});

test("按根因操作去重而非请求哈希：同漏洞类别 + 同端点 + 同根因签名合并为同组，不同端点不合并", () => {
  const probe = baseFinding({
    finding_id: 10,
    evidence_version: 2,
    report: "",
    root_cause: "q 参数 '1' OR '1'='1' 被拼接进 /api/search?id=123 的 SQL 语句，返回 0xdeadbeef 与 500",
    bindings: [
      {role: "baseline", method: "GET", url: "/api/search?q=hello", status: 200, resp_hash: "aaaa1111"},
      {role: "proof", method: "GET", url: "/api/search?q=1'", status: 500, resp_hash: "bbbb2222", resp_len: 900},
    ],
  });
  const variant = baseFinding({
    finding_id: 11,
    evidence_version: 4,
    report: "",
    root_cause: "q 参数 '2' OR '2'='2' 被拼接进 /api/search?id=456 的 SQL 语句，返回 0xcafebabe 与 500",
    bindings: [
      {role: "baseline", method: "GET", url: "/api/search?q=hello", status: 200, resp_hash: "aaaa1111"},
      {role: "proof", method: "GET", url: "/api/search?q=2'", status: 500, resp_hash: "dddd3333", resp_len: 910},
    ],
  });
  const otherEndpoint = baseFinding({
    finding_id: 12,
    evidence_version: 5,
    report: "",
    root_cause: "q 参数被拼接进 /api/user?id=1 的 SQL 语句，返回 500",
    bindings: [
      {role: "baseline", method: "GET", url: "/api/user?id=1", status: 200, resp_hash: "eeee"},
      {role: "proof", method: "GET", url: "/api/user?id=1'", status: 500, resp_hash: "ffff", resp_len: 500},
    ],
  });
  const otherClass = baseFinding({
    finding_id: 13,
    vulnclass: "XSS",
    evidence_version: 1,
    report: "",
    root_cause: "q 参数被拼接进 /api/search?id=1 的 SQL 语句，返回 500",
    bindings: [
      {role: "baseline", method: "GET", url: "/api/search?q=hello", status: 200, resp_hash: "aaaa1111"},
      {role: "proof", method: "GET", url: "/api/search?q=<script>", status: 200, resp_hash: "9999", resp_len: 700},
    ],
  });

  const r = buildAdjudicationReport({findings: [probe, variant, otherEndpoint, otherClass]});
  assert.equal(r.summary.groups_total, 3);
  assert.equal(r.summary.duplicate_findings, 1);
  assert.equal(r.summary.merge_duplicate, 1);
  const group = r.groups.find((g) => g.finding_ids.length === 2)!;
  assert.deepEqual(group.finding_ids, [10, 11]);
  assert.equal(group.primary_finding_id, 11, "evidence_version 更高者为主发现");
  assert.deepEqual(group.duplicate_finding_ids, [10]);

  const dup = r.items.find((i) => i.finding_id === 10)!;
  assert.equal(dup.verdict, "merge_duplicate");
  assert.equal(dup.primary, false);
  assert.equal(dup.duplicate_of, 11);
  assert.equal(dup.judge_packet, null);
  const dupGap = dup.gaps.find((g) => g.code === "duplicate_root_cause")!;
  assert.equal(dupGap.severity, "low");
  assert.ok(dupGap.recommendation.includes("合并到主发现 #11"));

  const primary = r.items.find((i) => i.finding_id === 11)!;
  assert.equal(primary.verdict, "ready_for_adjudication");
  assert.equal(primary.primary, true);
  assert.ok(primary.judge_packet);

  // 不同端点 / 不同漏洞类别的主发现各自独立
  const ids = r.items.filter((i) => i.primary).map((i) => i.finding_id).sort((a, b) => a - b);
  assert.deepEqual(ids, [11, 12, 13]);
  assert.ok(r.recommendations.some((x) => x.includes("同一根因操作")));
});

test("无根因的发现不互相合并（键附 finding_id），避免误合并；根因签名剥离易变令牌", () => {
  const r = buildAdjudicationReport({
    findings: [
      baseFinding({finding_id: 21, report: "", root_cause: ""}),
      baseFinding({finding_id: 22, report: "", root_cause: ""}),
    ],
  });
  assert.equal(r.summary.groups_total, 2);
  assert.equal(r.summary.duplicate_findings, 0);
  assert.equal(r.items[0]!.dedupe_key.includes("#21"), true);
  assert.equal(r.items[1]!.dedupe_key.includes("#22"), true);

  const a = rootCauseSignature("q 参数 ' OR 1=1 -- 被拼接进 /api/search?id=123 的 SQL 语句 0xdeadbeef");
  const b = rootCauseSignature("q 参数 ' OR 2=2 -- 被拼接进 /api/search?id=999 的 SQL 语句 0x1234abcd");
  assert.equal(a, b);
  assert.ok(!/[0-9]/.test(a), "签名中不应残留数字");
  assert.ok(a.includes("sql"));
  assert.equal(rootCauseSignature(""), "");
});

test("排除状态：false_positive / duplicate / ignored / pending / in_progress 不进入回放计划", () => {
  const r = buildAdjudicationReport({
    findings: [
      baseFinding({finding_id: 1, status: "false_positive"}),
      baseFinding({finding_id: 2, status: "pending"}),
      baseFinding({finding_id: 3, status: "in_progress"}),
      baseFinding({finding_id: 4, status: "duplicate"}),
      baseFinding({finding_id: 5, status: "ignored"}),
      baseFinding({finding_id: 6, status: "confirmed"}),
      baseFinding({finding_id: 6, status: "confirmed"}), // 重复 id 去重
    ],
  });
  assert.equal(r.summary.findings_total, 1);
  assert.equal(r.summary.findings_excluded, 5);
  assert.equal(r.items.length, 1);
  assert.equal(r.items[0]!.finding_id, 6);

  const empty = buildAdjudicationReport({findings: []});
  assert.equal(empty.verdict, "empty");
  assert.equal(empty.summary.judge_packets, 0);
  assert.ok(empty.recommendations.some((x) => x.includes("没有可进入独立回放")));
});

test("破坏性类别追加隔离要求；输出上限 100 且 summary 统计全量", () => {
  const destructive = buildAdjudicationReport({
    findings: [baseFinding({vulnclass: "RCE", name: "命令注入导致远程代码执行"})],
  });
  assert.ok(destructive.items[0]!.fresh_environment.some((e) => e.includes("破坏性/状态改变类")));
  assert.ok(destructive.items[0]!.fresh_environment.some((e) => e.includes("禁止在共享实例重放")));

  const many = Array.from({length: 130}, (_, i) =>
    baseFinding({
      finding_id: i + 1,
      report: "",
      root_cause: `q 参数被拼接进 /api/item${i} 的 SQL 语句导致 500 报错`,
      bindings: [{role: "proof", method: "GET", url: `/api/item${i}?id=1'`, status: 500, resp_hash: "bbbb", resp_len: 800}],
    }),
  );
  const r = buildAdjudicationReport({findings: many});
  assert.equal(r.items.length, ADJUDICATION_OUTPUT_LIMIT);
  assert.equal(r.summary.findings_total, 130);
  assert.equal(r.summary.groups_total, 130);
  assert.equal(r.summary.needs_inputs, 130);
  assert.equal(r.summary.gaps_high, 0);
  assert.equal(r.summary.gaps_medium, 130);
  // 同优先级按 finding_id 升序
  assert.equal(r.items[0]!.finding_id, 1);
  assert.equal(r.items[99]!.finding_id, 100);
});
