import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildOracleAuditReport,
  buildOracleFinding,
  type OracleFindingInput,
} from "../src/domains/findings/oracles.ts";

const base = (over: Partial<OracleFindingInput> = {}): OracleFindingInput => ({
  finding_id: 901,
  vulnclass: "SQL注入",
  name: "搜索接口报错注入",
  summary: "q 参数可触发数据库报错",
  evidence: "GET /api/search?q=1' -> HTTP/1.1 500 Internal Server Error，响应包含 SQL syntax error",
  severity: "high",
  status: "confirmed",
  verification_status: "verified",
  report: "",
  report_quality: {},
  bindings: [],
  ...over,
});

test("SQLi + 错误签名 → sqli / oracle_confirmed，命中 error_signature", () => {
  const r = buildOracleFinding(base()).result!;
  assert.equal(r.category, "sqli");
  assert.equal(r.verdict, "oracle_confirmed");
  assert.ok(r.oracles_present.includes("error_signature"));
  assert.equal(r.oracle_gap.includes("error_signature"), false);
  assert.ok(r.next_oracle_tests.length >= 1);
});

test("时间盲注 + sleep 延迟对照 → blind_sqli / oracle_confirmed，命中 timing", () => {
  const r = buildOracleFinding(base({
    vulnclass: "SQL注入（时间盲注）",
    name: "搜索接口时间盲注",
    summary: "q 参数可触发时间盲注",
    evidence: "payload: 1' OR SLEEP(2)-- 请求响应耗时 5 秒，对照请求响应耗时 0.1 秒",
  })).result!;
  assert.equal(r.category, "blind_sqli");
  assert.equal(r.verdict, "oracle_confirmed");
  assert.ok(r.oracles_present.includes("timing"));
  assert.equal(r.oracles_present.includes("error_signature"), false);
});

test("XSS 只有普通 200 响应 → oracle_weak；有反射回显 → confirmed 但提示弱预言机", () => {
  const weak = buildOracleFinding(base({
    vulnclass: "XSS",
    name: "搜索页反射型跨站脚本",
    summary: "q 参数存在反射型 XSS",
    evidence: "GET /search?q=test 返回 HTTP 200，页面正常展示搜索结果。",
  })).result!;
  assert.equal(weak.category, "xss");
  assert.equal(weak.verdict, "oracle_weak");
  assert.deepEqual(weak.oracles_present, []);
  assert.ok(weak.cautions.some((c) => c.includes("一般性观察")));
  assert.ok(weak.next_oracle_tests.some((t) => t.includes("反射") || t.includes("OOB") || t.includes("带外")));

  const reflected = buildOracleFinding(base({
    vulnclass: "XSS",
    name: "搜索页反射型跨站脚本",
    summary: "q 参数存在反射型 XSS",
    evidence: "GET /search?q=<script>alert(1)</script> 返回 200，响应中原样返回 <script>alert(1)</script>。",
  })).result!;
  assert.equal(reflected.verdict, "oracle_confirmed");
  assert.ok(reflected.oracles_present.includes("reflection"));
  assert.ok(reflected.cautions.some((c) => c.includes("较弱预言机")));
});

test("SSRF：内网元数据内容 → confirmed；interactsh 回调 → OOB confirmed", () => {
  const meta = buildOracleFinding(base({
    vulnclass: "SSRF",
    name: "URL 抓取接口 SSRF",
    summary: "url 参数可访问内网资源",
    evidence: "POST /api/fetch url=http://169.254.169.254/latest/meta-data/ 返回 200，响应包含实例 metadata 内容。",
  })).result!;
  assert.equal(meta.category, "ssrf");
  assert.equal(meta.verdict, "oracle_confirmed");
  assert.ok(meta.oracles_present.includes("internal_content"));

  const oob = buildOracleFinding(base({
    vulnclass: "SSRF",
    name: "URL 抓取接口 SSRF",
    summary: "url 参数可访问内网资源",
    evidence: "提交 http://xxx.interactsh.com 后收到 DNS 回调记录，确认带外请求成功。",
  })).result!;
  assert.ok(oob.oracles_present.includes("oob"));
  assert.equal(oob.verdict, "oracle_confirmed");
});

test("RCE：有 whoami/uid 输出 → confirmed；只说上传成功 → weak", () => {
  const confirmed = buildOracleFinding(base({
    vulnclass: "RCE",
    name: "上传接口导致远程代码执行",
    summary: "上传后远程代码执行",
    evidence: "POST /api/upload 返回 200；随后执行 whoami 返回 uid=33(www-data) gid=33(www-data)。",
  })).result!;
  assert.equal(confirmed.category, "rce_cmd");
  assert.equal(confirmed.verdict, "oracle_confirmed");
  assert.ok(confirmed.oracles_present.includes("execution_output"));

  const weak = buildOracleFinding(base({
    vulnclass: "RCE",
    name: "上传接口导致远程代码执行",
    summary: "上传后远程代码执行",
    evidence: "POST /api/upload 返回 HTTP 200，提示上传成功。",
  })).result!;
  assert.equal(weak.verdict, "oracle_weak");
});

test("IDOR：baseline+proof 绑定 → differential confirmed；只有 proof 无对照 → weak", () => {
  const withBaseline = buildOracleFinding(base({
    vulnclass: "IDOR",
    name: "订单越权访问",
    summary: "可越权读取他人订单",
    evidence: "",
    bindings: [
      { role: "baseline", method: "GET", url: "/api/orders/1000", status: 403 },
      { role: "proof", method: "GET", url: "/api/orders/1001", status: 200 },
    ],
  })).result!;
  assert.equal(withBaseline.category, "access_control");
  assert.equal(withBaseline.verdict, "oracle_confirmed");
  assert.ok(withBaseline.oracles_present.includes("differential"));

  const proofOnly = buildOracleFinding(base({
    vulnclass: "IDOR",
    name: "订单越权访问",
    summary: "可越权读取他人订单",
    evidence: "GET /api/orders/1001 返回 HTTP 200，包含他人订单详情数据。",
    bindings: [{ role: "proof", method: "GET", url: "/api/orders/1001", status: 200 }],
  })).result!;
  assert.equal(proofOnly.verdict, "oracle_weak");
  assert.equal(proofOnly.oracles_present.includes("differential"), false);
  assert.ok(proofOnly.oracles_present.length === 0 || !proofOnly.oracles_present.includes("differential"));
});

test("开放重定向 Location 差异 → confirmed；无任何观察与预言机 → oracle_missing", () => {
  const redirect = buildOracleFinding(base({
    vulnclass: "开放重定向",
    name: "登录跳转参数开放重定向",
    summary: "next 参数可跳转到外部站点",
    evidence: "GET /login?next=https://evil.example/ 返回 302，Location: https://evil.example/。",
  })).result!;
  assert.equal(redirect.category, "open_redirect");
  assert.equal(redirect.verdict, "oracle_confirmed");
  assert.ok(redirect.oracles_present.includes("location_redirect"));

  const missing = buildOracleFinding(base({
    vulnclass: "SQL注入",
    name: "搜索接口注入",
    summary: "存在注入",
    evidence: "已确认存在注入",
  })).result!;
  assert.equal(missing.verdict, "oracle_missing");
  assert.ok(missing.cautions.some((c) => c.includes("没有任何非 LLM 预言机")));
  assert.ok(missing.oracle_gap.includes("error_signature"));
});

test("未归类类别使用通用预言机集合，并提示类别不明；pending/false_positive 排除", () => {
  const unknown = buildOracleFinding(base({
    vulnclass: "Cloud Misconfiguration",
    name: "存储桶公开",
    summary: "对象存储可匿名列举",
    evidence: "GET https://bucket.example/?list 返回 HTTP 200，响应包含文件列表 XML。",
  })).result!;
  assert.equal(unknown.category, "generic");
  assert.equal(unknown.vuln_class_known, false);
  assert.ok(unknown.cautions.some((c) => c.includes("未能归类")));

  const pending = buildOracleFinding(base({ finding_id: 902, status: "pending" }));
  assert.equal(pending.result, null);
  assert.ok(pending.excluded?.reason.includes("pending"));
});

test("排序、汇总、截断与空输入", () => {
  const report = buildOracleAuditReport([
    base({ finding_id: 951 }),
    base({ finding_id: 952, vulnclass: "XSS", name: "反射型 XSS", summary: "q 参数 XSS", evidence: "GET /s?q=1 返回 HTTP 200 正常页面内容展示" }),
    base({ finding_id: 953, vulnclass: "SQL注入", name: "注入", summary: "存在注入", evidence: "已确认存在注入" }),
    base({ finding_id: 954, status: "false_positive" }),
  ]);
  assert.equal(report.summary.findings_in_scope, 4);
  assert.equal(report.summary.eligible, 3);
  assert.equal(report.summary.excluded, 1);
  assert.equal(report.summary.oracle_confirmed, 1);
  assert.equal(report.summary.oracle_weak, 1);
  assert.equal(report.summary.oracle_missing, 1);
  assert.equal(report.findings[0]!.verdict, "oracle_missing");
  assert.equal(report.findings[report.findings.length - 1]!.verdict, "oracle_confirmed");
  assert.equal(report.summary.by_category.sqli?.total, 2);
  assert.equal(report.summary.by_category.xss?.weak, 1);
  assert.ok((report.summary.oracle_usage.error_signature ?? 0) >= 1);
  assert.ok(report.recommendations.some((r) => r.includes("OOB/时间/错误签名/对照差分/执行输出")));

  const truncated = buildOracleAuditReport([base({ finding_id: 961 }), base({ finding_id: 962 })], 1);
  assert.equal(truncated.findings.length, 1);
  assert.equal(truncated.summary.truncated, true);
  const empty = buildOracleAuditReport([]);
  assert.equal(empty.summary.eligible, 0);
  assert.ok(empty.recommendations.some((r) => r.includes("没有进入预言机证据审计")));
  assert.ok(empty.limits.length >= 3);
});
