# `audit_business_logic_preconditions` — 业务逻辑状态前提对照审计

> 只读、确定性：只检查证据/报告是否写明业务状态前提，不修改任何状态、不自动判误报、不替代独立复核。

## 依据（详见 `docs/research/2026-12-27.md` 第 14 节）

- **AIMultiple 24-LLM 基准**（2026-12-26 快照）：70 次运行 1,928 条发现中 87 条（4.5%）误报；24 个模型中 22 个报告了答案集之外的业务逻辑错误；报告规范强调“余额或内部账本变动不自动等同外部资金损失、可提现或可消费”“复现时须说明使用新的合规初始状态，不能把历史已退款订单当作可直接重放的订单”。
- **ARTEX Lite**（arXiv:2612.23195）：引文真实却不受证据支持（如把“本来不需要鉴权”当作绕过）→ 业务逻辑结论同样必须给出状态前提与对照。
- **CyberWarBench**（2026-12-22）：结论不能靠自证 → 状态变化需要前后对照与独立复核。

## 识别与分类

业务逻辑信号（vulnclass/name/summary）：支付/退款/余额/提现/订单/优惠券/积分/库存/竞态/并发/幂等/审批/状态机/账本等（中英文）。类别按优先级：`concurrency` > `payment_refund` > `workflow` > `coupon_points_price` > `order_inventory` > `generic_business_logic`。

## 通用检查（均必需）

| id | 判定 |
| --- | --- |
| `initial_state` | 证据/报告写明新的/已重置的初始状态（非历史已退款或已消费状态） |
| `state_change` | 给出状态前后具体变化（数值/字段前后对比），或已绑定 baseline+proof 流量 |
| `control_baseline` | baseline 绑定，或正常流程/另一账号对照 |
| `impact_boundary` | 区分外部实际影响（资金损失/可提现/可消费/到账）与内部账本/记录变化 |

## 类别专项（必需）

- `payment_refund`：`order_state`（已支付/支付成功/未退款/订单状态等）
- `concurrency`：`concurrent_execution`（并发/同时/并行/多线程等）+ `repeat_count`（并发/请求/线程/次/轮数量，需带单位）
- `coupon_points_price`：`abuse_scope`（多账号对照，或单账号无限/重复领取证据）
- `order_inventory`：`quantity_observation`（库存/数量等可计数指标前后值）
- `workflow`：`state_sequence`（状态转换顺序：状态由…变为…、步骤、→）

## 输出

- `summary`：范围内 / eligible / excluded、`documented`、`missing`、`missing_by_check`、`returned`、`truncated`
- `findings[]`（missing 优先 → 缺失项少 → 高严重度）：`category`、`verdict`（`preconditions_documented` / `missing_preconditions`）、`checks[]`、`missing[]`、`cautions[]`、`next_checks[]`
- `excluded[]`（误报/重复/忽略、非业务逻辑类）、`recommendations[]`、`limits[]`

## 接入

- 模块：`pihost/src/domains/findings/business-logic.ts`
- 工具：`pihost/src/domains/findings/tools.ts` 注册 `audit_business_logic_preconditions`
- 迁移：`pihost/migrations/0142_business_logic_preconditions.sql`（agents：mainagent / planner / worker / pentest）
- 引擎：`pihost/src/domains/tasks/engine.ts`（planner / wrap-up / worker）；`pihost/src/domains/tools/platform.ts`（`PENTEST_TOOLS`）

## 验证

```sh
cd pihost
node --import tsx --test tests/business-logic-preconditions.test.ts   # 9/9 pass
npm run typecheck                                                     # pass
```
