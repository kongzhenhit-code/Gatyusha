# `audit_verification_oracles` — 非 LLM 验证预言机证据审计

> 只读、确定性：按漏洞类别检查确认漏洞的证据/绑定/报告中是否出现了“非 LLM 预言机”确认信号（OOB 回连、时间盲注延迟、错误签名、反射回显、状态前后变化、执行输出、内网内容、Location 跳转头、文件访问、baseline/proof 差分）；不修改任何状态、不自动判误报、不替代独立复核。

## 依据（详见 `docs/research/2026-12-27.md` 第 16 节）

- **Pentest-Swarm-AI**（armur-ai，2026-12 开源，自称 XBOW 开源替代）：核心卖点是 **non-LLM verification oracles**（OOB / differential / timing），逐条发现用非 LLM 预言机对真实目标确认，输出 VERIFIED 证据而不是 maybes。
- **sekin.in 验证门槛**（2026-12）：可复现触发 + 候选请求相对基线产生差异 + 影响绑定到报告位置。
- **BaaRai/ARTEX 社区版**（2026-12-26 提交）：持续强化 quote verification / evidence，每个发现必须绑定证明它的资产与流量。
- **CyberPersistBench**（arXiv:2609.36573）：原生校验不靠模型自证；**I2R-Bench**（arXiv:2612.21683）：利用成功幻觉需要可靠的独立结果验证。

## 预言机信号

| id | 判定（证据/报告/绑定备注文本） |
| --- | --- |
| `oob` | collaborator / interactsh / dnslog / oast / out-of-band / oob / 回调 / 回连 / 带外 / ceye.io / webhook.site / canarytoken |
| `timing` | `sleep(n)` / `pg_sleep` / `benchmark(` / time-based / 时间盲注 / 延迟 N 秒 / 响应耗时 N ms / 响应延迟 |
| `error_signature` | SQL syntax / syntax error / `ORA-xxxxx` / SQLSTATE / mysql_fetch / stack trace / Traceback / Fatal error / 系统异常 / 数据库报错 |
| `reflection` | `<script>` / `alert(` / `onerror=` / payload 反射/回显/原样/出现在 / 原样返回 / 响应包含 payload/标记 / 回显 |
| `state_change` | 由/从 N 元（积分/件/次）变为/增加到/减少到 M / before…after |
| `execution_output` | `uid=N` / `root:x:0:0` / whoami / 命令回显/输出 / 执行结果/输出 / stdout / uname / hostname / webshell / 表达式求值 |
| `internal_content` | 169.254.169.254 / metadata / 实例元数据 / 内网地址/服务/响应 / 127.0.0.1 / localhost / internal service |
| `location_redirect` | `Location: http(s)://` / 302…URL / 重定向到 / 跳转到 / redirected to |
| `file_access` | `root:x:0:0` / `/etc/passwd` / 上传后可访问或返回内容 / 文件内容返回/读取 / 任意文件读取 / `.php/.jsp/.aspx` 可访问 |
| `differential` | 同时存在 `baseline` 与 `proof`/`verification` 角色绑定；或文本中出现对照组差异描述 |

## 漏洞类别 → 期望预言机

按 `blind_sqli > sqli > ssti > xxe > rce_cmd > ssrf > xss > open_redirect > file_upload > path_traversal > access_control > info_disclosure > generic` 优先匹配（类别来自 vulnclass + name + summary）；未归类走通用集合。

| 类别 | 期望预言机（任一命中即 confirmed） |
| --- | --- |
| `blind_sqli` | timing / oob / differential |
| `sqli` | error_signature / timing / oob / differential |
| `ssti` | execution_output / oob / reflection |
| `xxe` | oob / internal_content / file_access |
| `rce_cmd` | execution_output / oob / timing |
| `ssrf` | oob / differential / internal_content |
| `xss` | reflection / oob |
| `open_redirect` | location_redirect / differential |
| `file_upload` | file_access / execution_output / oob |
| `path_traversal` | file_access / error_signature / internal_content |
| `access_control` | differential |
| `info_disclosure` | differential / error_signature / reflection / internal_content |

## 输出

- 单条：`verdict`：`oracle_confirmed`（命中该类别期望预言机之一）/ `oracle_weak`（无期望预语机但存在一般观察：响应/状态码/返回/输出等，或带方法+URL 的 proof 绑定）/ `oracle_missing`（既无预言机也无像样观察）
- `oracles_present[]`、`expected_oracles[]`、`oracle_gap[]`、`category`、`vuln_class_known`
- `cautions[]`：missing 提示“没有任何非 LLM 预言机确认信号”；weak 提示可能把普通响应/错误页当证据；仅错误签名/反射等弱预言机命中时提示补更强确认；类别不明提示
- `next_oracle_tests[]`：按 `oracle_gap` 给出最多 3 条最小验证建议（OOB/时间/差分/执行输出等）
- 报告级：`summary`（confirmed / weak / missing 计数、`by_category`、`oracle_usage`、截断）、`excluded[]`（pending / in_progress / false_positive / duplicate / ignored）、`recommendations[]`、`limits[]`

## 与证据门联动

`audit_report_readiness` / `report-jobs` 的 `evidence_gate` 已接入本模块：`oracle_missing` → 证据门 blocker `missing_oracle_confirmation`（仅提醒），`oracle_weak` → 提醒补强确认；`/publish` 前可用 `summarize_task_audits` 查看聚合后的 `oracle_missing`/`oracle_weak` 数量。

## 接入

- 模块：`pihost/src/domains/findings/oracles.ts`
- 工具：`pihost/src/domains/findings/tools.ts` 注册 `audit_verification_oracles`
- 迁移：`pihost/migrations/0144_verification_oracles.sql`（agents：mainagent / planner / worker / pentest）
- 引擎：`pihost/src/domains/tasks/engine.ts`（planner / wrap-up / worker）；`pihost/src/domains/tools/platform.ts`（`PENTEST_TOOLS`）

## 验证

```sh
cd pihost
node --import tsx --test tests/verification-oracles.test.ts   # 9/9 pass
npm run typecheck                                             # pass
```
