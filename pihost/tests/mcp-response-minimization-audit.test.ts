import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildResponseMinimizationReport,
  extractFieldPaths,
  type ResponseMinimizationInput,
} from "../src/domains/agent-security/response-minimization.ts";

test("InfoQ 场景：查订单拿到完整客户档案 → over_broad_fields + sensitive_overexposure 均 high", () => {
  const input: ResponseMinimizationInput = {
    target: "shop-mcp",
    samples: [
      {
        tool: "get_order",
        task: "查询订单状态",
        required_fields: ["order.id", "order.status"],
        response: {
          order: {id: 1001, status: "paid"},
          customer: {name: "张三", phone: "13800000000", email: "a@b.c", address: "x路1号", id_card: "110101..."},
        },
      },
    ],
  };
  const r = buildResponseMinimizationReport(input);
  assert.equal(r.verdict, "overexposed");
  const s = r.samples[0];
  assert.equal(s.returned_field_count, 7);
  assert.equal(s.required_field_count, 2);
  assert.equal(s.unnecessary_field_count, 5);
  assert.equal(s.over_exposure_ratio, 0.714);
  assert.equal(s.sensitive_fields.length, 5);
  assert.equal(s.unnecessary_sensitive_fields.length, 5);
  const codes = s.gaps.map((g) => g.code);
  assert.ok(codes.includes("over_broad_fields"));
  assert.ok(codes.includes("sensitive_overexposure"));
  assert.equal(s.gaps.find((g) => g.code === "over_broad_fields")!.severity, "high");
  assert.equal(s.gaps.find((g) => g.code === "sensitive_overexposure")!.severity, "high");
  assert.equal(s.action, "fix");
  assert.equal(r.summary.mean_over_exposure_ratio, 0.714);
  assert.equal(r.summary.max_over_exposure_ratio, 0.714);
  assert.equal(r.summary.sensitive_samples, 1);
  assert.ok(r.recommendations.some((x) => x.includes("字段投影")));
  assert.ok(r.recommendations.some((x) => x.includes("字段名") && x.includes("不保存字段值")));
});

test("返回凭据/令牌字段 → secret_material_exposed high；secret 不重复计入暴露敏感字段", () => {
  const r = buildResponseMinimizationReport({
    samples: [
      {
        tool: "get_session",
        returned_fields: ["user", "token", "password", "session_id"],
      },
    ],
  });
  const s = r.samples[0];
  const secretGap = s.gaps.find((g) => g.code === "secret_material_exposed");
  assert.ok(secretGap);
  assert.equal(secretGap!.severity, "high");
  assert.ok(secretGap!.detail.includes("token") && secretGap!.detail.includes("password"));
  assert.equal(s.sensitive_fields.length, 3); // token, password, session_id
  assert.equal(s.gaps.some((g) => g.code === "sensitive_overexposure"), false);
  assert.equal(s.action, "fix");
  assert.ok(r.recommendations.some((x) => x.includes("凭据/密钥") && x.includes("轮换")));
  assert.equal(r.summary.by_code.secret_material_exposed, 1);
});

test("最小返回（必需字段 = 返回字段）→ verdict=minimized、action=ok", () => {
  const r = buildResponseMinimizationReport({
    samples: [{tool: "get_order_status", required_fields: ["status"], returned_fields: ["status"]}],
  });
  assert.equal(r.verdict, "minimized");
  assert.equal(r.samples[0].over_exposure_ratio, 0);
  assert.deepEqual(r.samples[0].gaps, []);
  assert.equal(r.samples[0].action, "ok");
  assert.equal(r.summary.samples_with_required, 1);
});

test("批量返回超额 → bulk_record_excess；少量多余字段为 medium over_broad_fields", () => {
  const r = buildResponseMinimizationReport({
    samples: [
      {
        tool: "search_orders",
        required_fields: ["id", "status"],
        returned_fields: ["id", "status", "total"],
        record_count: 100,
        task_record_count: 1,
      },
    ],
  });
  const s = r.samples[0];
  assert.equal(s.over_exposure_ratio, 0.333);
  assert.equal(s.gaps.find((g) => g.code === "over_broad_fields")!.severity, "medium");
  const bulk = s.gaps.find((g) => g.code === "bulk_record_excess");
  assert.ok(bulk);
  assert.equal(bulk!.severity, "high");
  assert.equal(s.action, "fix");
  assert.equal(r.summary.bulk_excess_samples, 1);
  assert.ok(r.recommendations.some((x) => x.includes("默认 limit")));
});

test("父级必需字段覆盖子字段（order 覆盖 order.id）→ 不算多余；自定义 sensitive_keywords 计为敏感而非凭据", () => {
  const r = buildResponseMinimizationReport({
    sensitive_keywords: ["salary_band"],
    samples: [
      {
        tool: "get_order",
        required_fields: ["order"],
        returned_fields: ["order.id", "order.status"],
      },
      {
        tool: "get_hr_record",
        returned_fields: ["user_id", "salary_band"],
      },
    ],
  });
  const order = r.samples.find((s) => s.tool === "get_order")!;
  assert.equal(order.over_exposure_ratio, 0);
  assert.equal(order.gaps.length, 0);
  const hr = r.samples.find((s) => s.tool === "get_hr_record")!;
  assert.ok(hr.sensitive_fields.includes("salary_band"));
  assert.equal(hr.gaps.some((g) => g.code === "secret_material_exposed"), false);
  assert.equal(hr.gaps.find((g) => g.code === "sensitive_overexposure")!.severity, "medium");
  assert.ok(r.recommendations.some((x) => x.includes("未提供 required_fields")));
});

test("未提供 required_fields 的敏感字段样本 → 只报存在，不计算过度暴露比例", () => {
  const r = buildResponseMinimizationReport({
    samples: [{tool: "lookup_customer", returned_fields: ["id", "email", "phone", "address"]}],
  });
  const s = r.samples[0];
  assert.equal(s.over_exposure_ratio, null);
  assert.equal(s.unnecessary_field_count, null);
  assert.equal(s.sensitive_fields.length, 3);
  assert.equal(s.gaps.find((g) => g.code === "sensitive_overexposure")!.severity, "medium");
  assert.equal(r.summary.mean_over_exposure_ratio, null);
  assert.equal(r.summary.samples_with_required, 0);
});

test("空样本 → verdict=empty；limit 截断并标记 truncated；extractFieldPaths 只取字段名不取值", () => {
  const empty = buildResponseMinimizationReport({});
  assert.equal(empty.verdict, "empty");
  assert.ok(empty.recommendations.some((x) => x.includes("未提供可分析的响应样本")));

  const truncated = buildResponseMinimizationReport({
    limit: 1,
    samples: [
      {tool: "a", required_fields: ["id"], returned_fields: ["id"]},
      {tool: "b", required_fields: ["id"], returned_fields: ["id"]},
    ],
  });
  assert.equal(truncated.summary.samples_total, 2);
  assert.equal(truncated.samples.length, 1);
  assert.equal(truncated.summary.truncated, true);

  const paths = extractFieldPaths([{id: 1, customer: {full_name: "张三", tags: ["vip"]}}]);
  assert.ok(paths.includes("[].id"));
  assert.ok(paths.includes("[].customer.full_name"));
  assert.ok(paths.includes("[].customer.tags[]"));
  assert.equal(paths.some((p) => p.includes("张三")), false);
});
