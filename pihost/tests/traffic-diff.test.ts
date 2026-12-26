import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildTrafficDiffReport,
  pathOnly,
  type TrafficDiffBindingInput,
  type TrafficDiffInput,
} from "../src/domains/findings/traffic-diff.ts";

const json = (v: unknown) => JSON.stringify(v);
const binding = (
  id: string,
  role: string,
  status: number,
  body: string,
  extra: Partial<TrafficDiffBindingInput> = {},
  snapshot: Record<string, unknown> = {},
): TrafficDiffBindingInput => ({
  binding_id: id,
  role,
  snapshot: {
    method: "GET",
    url: "https://target.example/api/users/2",
    status,
    content_type: "application/json",
    req_hash: `req-${id}`,
    resp_hash: `resp-${id}`,
    resp_len: Buffer.byteLength(body),
    ...snapshot,
  },
  resp_body: body,
  ...extra,
});

const input = (over: Partial<TrafficDiffInput>): TrafficDiffInput => ({
  finding_id: 51,
  vulnclass: "IDOR",
  name: "用户资料越权读取",
  summary: "可越权读取他人资料",
  bindings: [],
  ...over,
});

test("403 baseline → 200 proof 且请求头变化 → differential_observed，仅输出头名称", () => {
  const base = binding("b1", "baseline", 403, json({error: "forbidden"}), {}, {
    req_head: "GET /api/users/2 HTTP/1.1\r\nAuthorization: Bearer secret-baseline-token\r\nHost: target",
    req_hash: "req-a", resp_hash: "resp-a",
  });
  const proof = binding("b2", "proof", 200, json({id: 2, name: "victim"}), {}, {
    req_head: "GET /api/users/2 HTTP/1.1\r\nAuthorization: Bearer secret-proof-token\r\nHost: target",
    req_hash: "req-b", resp_hash: "resp-b",
  });
  const r = buildTrafficDiffReport(input({bindings: [base, proof]}));
  assert.equal(r.verdict, "differential_observed");
  assert.equal(r.auth_claim, true);
  assert.equal(r.baseline?.status, 403);
  assert.equal(r.proof?.status, 200);
  assert.equal(r.comparison?.status_class_changed, true);
  assert.equal(r.comparison?.meaningful_status_difference, true);
  assert.deepEqual(r.comparison?.changed_request_headers, ["authorization"]);
  assert.equal(r.comparison?.request_changed, true);
  assert.deepEqual(r.binding_counts, {baseline: 1, proof: 1, verification: 0, supporting: 0});
  assert.ok(r.reasons.some((s) => s.includes("403") && s.includes("200")));
  const serialized = JSON.stringify(r);
  assert.ok(!serialized.includes("secret-baseline-token"));
  assert.ok(!serialized.includes("secret-proof-token"));
});

test("两端响应完全一致 → no_meaningful_difference 并提示不能证明漏洞", () => {
  const base = binding("b1", "baseline", 200, json({page: "home"}), {}, {req_hash: "r1", resp_hash: "same"});
  const proof = binding("b2", "proof", 200, json({page: "home"}), {}, {req_hash: "r2", resp_hash: "same"});
  const r = buildTrafficDiffReport(input({bindings: [base, proof]}));
  assert.equal(r.verdict, "no_meaningful_difference");
  assert.equal(r.comparison?.resp_hash_equal, true);
  assert.equal(r.comparison?.body.format, "json");
  assert.equal(r.comparison?.body.changed.length, 0);
  assert.ok(r.cautions.some((s) => s.includes("不能据此证明漏洞")));
});

test("只有 proof、缺 baseline → missing_baseline + 最小对照建议（不含 query 敏感参数）", () => {
  const proof = binding("b2", "proof", 200, json({id: 2}), {}, {
    method: "POST",
    url: "https://target.example/api/orders/1001?token=secret-query",
    req_hash: "r2", resp_hash: "p2",
  });
  const r = buildTrafficDiffReport(input({bindings: [proof]}));
  assert.equal(r.verdict, "missing_baseline");
  assert.equal(r.baseline, null);
  assert.equal(r.proof?.binding_id, "b2");
  assert.equal(r.suggested_control?.method, "POST");
  assert.equal(r.suggested_control?.path, "/api/orders/1001");
  assert.ok(r.suggested_control?.change.includes("移除 Authorization/Cookie"));
  assert.ok(r.cautions.some((s) => s.includes("ARTEX")));
  assert.ok(!JSON.stringify(r).includes("secret-query"));
});

test("只有 baseline、缺 proof → missing_proof", () => {
  const base = binding("b1", "baseline", 401, "", {}, {req_hash: "r1", resp_hash: "a1"});
  const r = buildTrafficDiffReport(input({bindings: [base]}));
  assert.equal(r.verdict, "missing_proof");
  assert.equal(r.proof, null);
  assert.ok(r.cautions.some((s) => s.includes("只有对照请求无法证明漏洞")));
});

test("无绑定或只有 supporting → no_bindings", () => {
  assert.equal(buildTrafficDiffReport(input({bindings: []})).verdict, "no_bindings");
  const sup = binding("s1", "supporting", 200, "{}");
  const r = buildTrafficDiffReport(input({bindings: [sup]}));
  assert.equal(r.verdict, "no_bindings");
  assert.deepEqual(r.binding_counts, {baseline: 0, proof: 0, verification: 0, supporting: 1});
});

test("同为 200 但 JSON 字段不同 → differential_observed，敏感字段脱敏且给出字段差异", () => {
  const baseBody = json({user: {id: 1001, name: "attacker", token: "eyJhbGciOiJIUzI1NiJ9.secret-one"}});
  const proofBody = json({user: {id: 1002, name: "victim", token: "eyJhbGciOiJIUzI1NiJ9.secret-two"}});
  const base = binding("b1", "baseline", 200, baseBody, {}, {req_hash: "r1", resp_hash: "h1"});
  const proof = binding("b2", "proof", 200, proofBody, {}, {req_hash: "r2", resp_hash: "h2"});
  const r = buildTrafficDiffReport(input({bindings: [base, proof]}));
  assert.equal(r.verdict, "differential_observed");
  assert.equal(r.comparison?.body.format, "json");
  assert.equal(r.comparison?.meaningful_content_difference, true);
  const changes = r.comparison?.body.changed ?? [];
  assert.ok(changes.some((c) => c.path === "user.id" && c.before === "1001" && c.after === "1002"));
  const tokenChange = changes.find((c) => c.path === "user.token");
  assert.ok(tokenChange);
  assert.ok(tokenChange!.before!.startsWith("<redacted "));
  assert.ok(tokenChange!.after!.startsWith("<redacted "));
  assert.ok(tokenChange!.before !== tokenChange!.after);
  const serialized = JSON.stringify(r);
  assert.ok(!serialized.includes("secret-one"));
  assert.ok(!serialized.includes("secret-two"));
  assert.ok(r.cautions.some((s) => s.includes("同为 2xx")));
});

test("200 → 500 状态级差异 → differential_observed 但提示错误页不等同于实际影响", () => {
  const base = binding("b1", "baseline", 200, json({ok: true}), {}, {req_hash: "r1", resp_hash: "h1"});
  const proof = binding("b2", "verification", 500, "Internal Server Error: SQL syntax error", {}, {req_hash: "r2", resp_hash: "h2"});
  const r = buildTrafficDiffReport(input({vulnclass: "SQL注入", name: "搜索注入", summary: "报错注入", bindings: [base, proof]}));
  assert.equal(r.verdict, "differential_observed");
  assert.equal(r.auth_claim, false);
  assert.equal(r.comparison?.status_class_changed, true);
  assert.equal(r.proof?.role, "verification");
  assert.ok(r.cautions.some((s) => s.includes("5xx")));
});

test("文本响应差异给出行数/样本，HTML 错误页与正常页可区分", () => {
  const base = binding("b1", "baseline", 200, "<html>\n<title>正常页面</title>\n<body>ok</body>\n</html>", {}, {req_hash: "r1", resp_hash: "h1"});
  const proof = binding("b2", "proof", 200, "<html>\n<title>正常页面</title>\n<body>hello attacker</body>\n</html>", {}, {req_hash: "r2", resp_hash: "h2"});
  const r = buildTrafficDiffReport(input({vulnclass: "XSS", name: "反射型XSS", summary: "参数回显", bindings: [base, proof]}));
  assert.equal(r.verdict, "differential_observed");
  assert.equal(r.comparison?.body.format, "text");
  assert.equal(r.comparison?.body.differing_lines, 2);
  assert.ok(r.comparison?.body.added_lines.some((l) => l.includes("hello attacker")));
  assert.ok(r.comparison?.body.removed_lines.some((l) => l.includes(">ok<")));
});

test("正文截断且前缀一致、完整哈希不同 → inconclusive 并提示分页确认", () => {
  const base = binding("b1", "baseline", 200, "A".repeat(100), {resp_truncated: true}, {req_hash: "r1", resp_hash: "hash-full-1"});
  const proof = binding("b2", "proof", 200, "A".repeat(100), {resp_truncated: true}, {req_hash: "r2", resp_hash: "hash-full-2"});
  const r = buildTrafficDiffReport(input({vulnclass: "XSS", bindings: [base, proof]}));
  assert.equal(r.verdict, "inconclusive");
  assert.equal(r.comparison?.body.partial, true);
  assert.equal(r.comparison?.body.content_diff_known, false);
  assert.ok(r.cautions.some((s) => s.includes("分页读取")));
});

test("二进制响应按哈希比较差异 → format=binary", () => {
  const base = binding("b1", "baseline", 200, "", {resp_binary: true}, {req_hash: "r1", resp_hash: "bin-1"});
  const proof = binding("b2", "proof", 200, "", {resp_binary: true}, {req_hash: "r2", resp_hash: "bin-2"});
  const r = buildTrafficDiffReport(input({vulnclass: "文件下载", bindings: [base, proof]}));
  assert.equal(r.comparison?.body.format, "binary");
  assert.equal(r.verdict, "differential_observed");
});

test("显式 binding 选择与路径归一化（去 host/query/fragment）", () => {
  assert.equal(pathOnly("https://target.example/api/users/2?token=x#frag"), "/api/users/2");
  assert.equal(pathOnly("/api/orders/1001?token=x"), "/api/orders/1001");
  const b1 = binding("b1", "baseline", 403, "deny", {}, {req_hash: "r1", resp_hash: "h1"});
  const b2 = binding("b2", "proof", 200, json({ok: true}), {}, {req_hash: "r2", resp_hash: "h2"});
  const b3 = binding("b3", "proof", 500, "boom", {}, {req_hash: "r3", resp_hash: "h3"});
  const r = buildTrafficDiffReport(input({bindings: [b1, b2, b3], proof_binding_id: "b3"}));
  assert.equal(r.proof?.binding_id, "b3");
  assert.equal(r.proof?.status, 500);
  assert.equal(r.verdict, "differential_observed");
  assert.ok(r.cautions.some((s) => s.includes("5xx")));
});

test("输入容错：非法 finding_id 为 null，空字段不崩溃", () => {
  const r = buildTrafficDiffReport({finding_id: "abc", bindings: [binding("b1", "baseline", 200, ""), binding("b2", "proof", 200, "")]});
  assert.equal(r.finding_id, null);
  assert.ok(["no_meaningful_difference", "inconclusive", "differential_observed"].includes(r.verdict));
});
