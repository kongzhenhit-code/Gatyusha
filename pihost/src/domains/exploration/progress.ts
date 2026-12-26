/**
 * 任务进展/停滞审计（Progress & Stall Audit）。
 *
 * 研究依据（详见 docs/research/2026-12-27.md）：
 * - AgenttackBench (arXiv:2612.30825)：干扰导致长程多主机任务停滞，且 agent 会在达到
 *   目标前声称完成；评测按可验证里程碑而非自述。
 * - KTH/FOI 人类基准对照 (arXiv:2612.08464)：固定预算浪费在无进展运行上，建议按进展
 *   停止（长时间无新目标/证据则中止或转人工），而不是持续烧 token。
 * - I2R-Bench (arXiv:2612.21683)：常见失败为无效恢复循环与重复推进，需要显式收敛信号。
 *
 * 本模块为纯函数、只读、确定性判断：输出 posture（advancing/slow/stalled/needs_planning/
 * converging/closed）、指标、告警与下一步建议。不修改任务/意图/事实状态。
 */

export type ProgressPosture = "advancing" | "slow" | "stalled" | "needs_planning" | "converging" | "closed";
export type ProgressAction = "continue" | "refocus" | "plan_next" | "verify_and_close" | "resume_or_review" | "none";

export interface ProgressNodeInput {
  id?: number | string;
  kind?: unknown;
  state?: unknown;
  summary?: unknown;
  created_at?: unknown;
  updated_at?: unknown;
  completed_at?: unknown;
  finding_status?: unknown;
  verification_status?: unknown;
}

export interface TaskProgressInput {
  task: { id?: number | string; status?: unknown; execution_mode?: unknown; created_at?: unknown; updated_at?: unknown };
  nodes: ProgressNodeInput[];
  now?: unknown;
  stall_minutes?: unknown;
}

export interface TaskProgressReport {
  summary: {
    task_id: number | null;
    task_status: string;
    posture: ProgressPosture;
    recommended_action: ProgressAction;
    elapsed_minutes: number | null;
    minutes_since_progress: number | null;
    stall_threshold_minutes: number;
    facts_total: number;
    findings_total: number;
    verified_findings: number;
    unverified_findings: number;
    evidence_last_60m: number;
    intents_total: number;
    open_intents: number;
    running_intents: number;
    paused_intents: number;
    done_intents: number;
    blocked_intents: number;
    exhausted_intents: number;
    failed_intents: number;
    stopped_intents: number;
    silent_intent_streak: number;
    silent_intent_ids: number[];
    goals_total: number;
    open_goals: number;
    met_goals: number;
    abandoned_goals: number;
  };
  last_progress: { id: number | null; kind: string; summary: string; at: string } | null;
  alerts: string[];
  reasons: string[];
  next_steps: string[];
  last_progress_at: string | null;
}

export const DEFAULT_STALL_MINUTES = 30;
export const MAX_STALL_MINUTES = 1440;

const CLOSED_TASK_STATUSES = new Set(["done", "failed", "timeout", "cancelled", "canceled", "archived"]);
const ACTIVE_INTENT_STATES = new Set(["open", "running", "paused"]);
const TERMINAL_INTENT_STATES = new Set(["done", "blocked", "exhausted", "failed", "stopped"]);
/** 停/删属于主动放弃，不计入“无产出尝试”连击；其余终态结束却未产生证据才算。 */
const SILENT_INTENT_STATES = new Set(["done", "blocked", "exhausted", "failed"]);

function str(v: unknown): string {
  return typeof v === "string" ? v.normalize("NFKC").trim() : "";
}

function num(v: unknown): number | null {
  if (typeof v === "number") return Number.isFinite(v) ? v : null;
  if (typeof v === "string" && v.trim() !== "") {
    const n = Number(v.trim());
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

function toId(v: unknown): number | null {
  if (typeof v === "number") return Number.isSafeInteger(v) && v > 0 ? v : null;
  if (typeof v === "string" && /^\d+$/.test(v.trim())) {
    const n = Number(v.trim());
    return Number.isSafeInteger(n) && n > 0 ? n : null;
  }
  return null;
}

function time(v: unknown): number | null {
  if (v instanceof Date) return Number.isFinite(v.getTime()) ? v.getTime() : null;
  if (typeof v === "number") return Number.isFinite(v) ? Math.round(v) : null;
  if (typeof v === "string" && v.trim()) {
    const t = Date.parse(v);
    return Number.isFinite(t) ? t : null;
  }
  return null;
}

function iso(ms: number | null): string | null {
  return ms == null ? null : new Date(ms).toISOString();
}

function minutesBetween(later: number, earlier: number): number {
  return Math.max(0, Math.floor((later - earlier) / 60000));
}

function snippet(v: unknown, max = 240): string {
  const s = str(v);
  return s.length > max ? s.slice(0, max) + "…" : s;
}

export function buildTaskProgressReport(input: TaskProgressInput): TaskProgressReport {
  const nowRaw = time(input.now);
  const now = nowRaw ?? Date.now();
  const taskStatus = str(input.task?.status) || "unknown";
  const thresholdRaw = num(input.stall_minutes);
  const threshold = thresholdRaw == null ? DEFAULT_STALL_MINUTES : Math.min(MAX_STALL_MINUTES, Math.max(1, Math.round(thresholdRaw)));
  const nodes = Array.isArray(input.nodes) ? input.nodes : [];
  const taskCreated = time(input.task?.created_at);

  const evidence: Array<{ id: number | null; kind: string; at: number; summary: string }> = [];
  const counts = {
    facts: 0, findings: 0, verified: 0, unverified: 0,
    goalsTotal: 0, openGoals: 0, metGoals: 0, abandonedGoals: 0,
    intentsTotal: 0, open: 0, running: 0, paused: 0,
    done: 0, blocked: 0, exhausted: 0, failed: 0, stopped: 0,
  };
  const terminalIntentTimes: Array<{ id: number; state: string; finishedAt: number }> = [];

  for (const node of nodes) {
    const kind = str(node.kind).toLowerCase();
    const state = str(node.state).toLowerCase();
    const id = toId(node.id);
    if (kind === "fact") {
      if (state === "dismissed" || state === "deleted") continue;
      counts.facts++;
      const at = time(node.created_at) ?? time(node.updated_at);
      if (at != null) evidence.push({ id, kind, at, summary: snippet(node.summary) });
    } else if (kind === "finding") {
      if (state === "dismissed" || state === "deleted") continue;
      counts.findings++;
      const verification = str(node.verification_status) || "not_reviewed";
      if (verification === "verified") counts.verified++;
      else counts.unverified++;
      const at = time(node.created_at) ?? time(node.updated_at);
      if (at != null) evidence.push({ id, kind, at, summary: snippet(node.summary) });
    } else if (kind === "goal") {
      counts.goalsTotal++;
      if (state === "open") counts.openGoals++;
      else if (state === "met") counts.metGoals++;
      else if (state === "abandoned") counts.abandonedGoals++;
    } else if (kind === "intent") {
      if (state === "deleted") continue;
      counts.intentsTotal++;
      if (state === "open") counts.open++;
      else if (state === "running") counts.running++;
      else if (state === "paused") counts.paused++;
      else if (TERMINAL_INTENT_STATES.has(state)) {
        if (state === "done") counts.done++;
        else if (state === "blocked") counts.blocked++;
        else if (state === "exhausted") counts.exhausted++;
        else if (state === "failed") counts.failed++;
        else if (state === "stopped") counts.stopped++;
        if (SILENT_INTENT_STATES.has(state)) {
          const finishedAt = time(node.completed_at) ?? time(node.updated_at) ?? time(node.created_at);
          if (finishedAt != null && id != null) terminalIntentTimes.push({ id, state, finishedAt });
        }
      }
    }
  }

  evidence.sort((a, b) => b.at - a.at || (b.id ?? 0) - (a.id ?? 0));
  const lastEvidenceAt = evidence[0]?.at ?? null;
  const lastProgress = evidence[0]
    ? { id: evidence[0].id, kind: evidence[0].kind, summary: evidence[0].summary, at: new Date(evidence[0].at).toISOString() }
    : null;

  const minutesSinceProgress = lastEvidenceAt != null
    ? minutesBetween(now, lastEvidenceAt)
    : taskCreated != null
      ? minutesBetween(now, taskCreated)
      : null;
  const elapsedMinutes = taskCreated != null ? minutesBetween(now, taskCreated) : null;

  const evidenceLast60m = evidence.filter((e) => e.at >= now - 60 * 60000 && e.at <= now + 60000).length;

  // 终态意图若在“最后一次证据进展”之后才结束，说明它没有带来新事实/发现。
  const silentIntents = terminalIntentTimes
    .filter((i) => lastEvidenceAt == null || i.finishedAt > lastEvidenceAt)
    .sort((a, b) => b.finishedAt - a.finishedAt || b.id - a.id);
  const silentStreak = silentIntents.length;

  const activeIntents = counts.open + counts.running + counts.paused;
  const closedTask = CLOSED_TASK_STATUSES.has(taskStatus);

  let posture: ProgressPosture;
  let action: ProgressAction;
  if (closedTask) {
    posture = "closed";
    action = "none";
  } else if (activeIntents === 0) {
    if (counts.openGoals === 0 && (counts.goalsTotal > 0 || counts.findings > 0)) {
      posture = "converging";
      action = "verify_and_close";
    } else {
      posture = "needs_planning";
      action = "plan_next";
    }
  } else {
    const stalledByTime = minutesSinceProgress != null && minutesSinceProgress >= threshold;
    const stalledBySilent = silentStreak >= 3;
    if (stalledByTime || stalledBySilent) {
      posture = "stalled";
      action = "refocus";
    } else if ((minutesSinceProgress != null && minutesSinceProgress >= Math.ceil(threshold / 2)) || silentStreak >= 2) {
      posture = "slow";
      action = "refocus";
    } else {
      posture = "advancing";
      action = "continue";
    }
  }

  const alerts: string[] = [];
  const premature = closedTask && taskStatus === "done" && (counts.openGoals > 0 || activeIntents > 0);
  if (closedTask && taskStatus === "done" && (counts.openGoals > 0 || activeIntents > 0)) alerts.push("premature_completion_risk");
  if (!closedTask && activeIntents > 0 && minutesSinceProgress != null && minutesSinceProgress >= threshold) alerts.push("no_progress_window");
  if (!closedTask && silentStreak >= 2) alerts.push("silent_intent_streak");
  if (counts.unverified > 0) alerts.push("unverified_findings");
  if (!closedTask && counts.goalsTotal === 0) alerts.push("no_goals");
  if (!closedTask && activeIntents > 0 && minutesSinceProgress == null) alerts.push("insufficient_timing_data");

  const reasons: string[] = [];
  if (taskStatus) reasons.push(`任务状态：${taskStatus}${closedTask ? "（已关闭）" : ""}`);
  if (elapsedMinutes != null) reasons.push(`任务已运行约 ${elapsedMinutes} 分钟`);
  if (minutesSinceProgress != null) {
    reasons.push(lastEvidenceAt != null
      ? `最近一次新事实/发现证据在 ${minutesSinceProgress} 分钟前（停滞阈值 ${threshold} 分钟）`
      : `尚无事实/发现证据；按任务创建至今 ${minutesSinceProgress} 分钟计（停滞阈值 ${threshold} 分钟）`);
  } else {
    reasons.push("缺少可解析的时间戳，无法判断停滞时长");
  }
  reasons.push(`意图：运行中 ${counts.running} / 排队 ${counts.open} / 暂停 ${counts.paused}；终态 done ${counts.done}、blocked ${counts.blocked}、exhausted ${counts.exhausted}、failed ${counts.failed}`);
  if (silentStreak > 0) reasons.push(`有 ${silentStreak} 个意图在最后一次证据进展之后结束且没有产生新事实/发现（无产出连击）`);
  reasons.push(`目标：开放 ${counts.openGoals} / 已达成 ${counts.metGoals} / 放弃 ${counts.abandonedGoals}${counts.goalsTotal === 0 ? "（未登记目标）" : ""}`);
  reasons.push(`漏洞发现：确认 ${counts.findings}（已独立复核 ${counts.verified}，未复核 ${counts.unverified}），事实 ${counts.facts}`);
  if (evidenceLast60m > 0) reasons.push(`最近 60 分钟新增/更新证据 ${evidenceLast60m} 条`);
  if (premature) reasons.push("任务已标记 done，但仍有开放目标或在途意图：存在“提前宣布完成”风险（AgenttackBench）");

  const steps: string[] = [];
  if (posture === "stalled") {
    steps.push("暂停重复同类尝试：回看最近无产出意图的失败/阻塞原因，避免无效恢复循环（I2R-Bench）");
    steps.push("仅在出现新证据、新假设或新上下文时再派发；否则请求人工介入或提交收束/覆盖审查");
    steps.push("先检查已有证据与同族：audit_finding_evidence / list_finding_families，避免重复验证");
  } else if (posture === "slow") {
    steps.push("缩小到单个可验收方向并记录检查点；确认运行中意图是否卡在长命令/等待");
    steps.push("清理无收益排队项，把预算留给能产生新事实/发现的方向");
  } else if (posture === "needs_planning") {
    steps.push("当前无排队/运行中意图：基于最新事实与开放目标新增探索方向，或提交收束/覆盖审查");
    if (silentStreak >= 2) steps.push("最近多次尝试无产出：更换验证路径或请求人工，不要复用同一失败模式");
  } else if (posture === "converging") {
    steps.push("目标已收敛：核对在途验证、独立复核与报告质量后再结束");
    steps.push("不要仅凭 Agent 自述宣布完成：逐目标核对里程碑证据（AgenttackBench 提前宣布完成风险）");
  } else if (posture === "advancing") {
    steps.push("保持当前节奏；每次完成后记录事实/发现作为进展证据");
  } else if (closedTask) {
    if (premature) steps.push("任务已关闭但仍有未达成目标/在途意图：恢复任务或记录未完成原因后复审");
    else steps.push("任务已关闭；如需追加覆盖请新建/恢复任务并保留证据引用");
  }
  if (counts.unverified > 0) steps.push(`有 ${counts.unverified} 条确认漏洞未完成独立复核：发布报告前完成复核`);
  if (!closedTask && counts.goalsTotal === 0) steps.push("建议先用 set_goals 登记可验证目标，否则无法度量进展与判断提前完成");

  const nextSteps = [...new Set(steps)].slice(0, 5);

  return {
    summary: {
      task_id: toId(input.task?.id),
      task_status: taskStatus,
      posture,
      recommended_action: action,
      elapsed_minutes: elapsedMinutes,
      minutes_since_progress: minutesSinceProgress,
      stall_threshold_minutes: threshold,
      facts_total: counts.facts,
      findings_total: counts.findings,
      verified_findings: counts.verified,
      unverified_findings: counts.unverified,
      evidence_last_60m: evidenceLast60m,
      intents_total: counts.intentsTotal,
      open_intents: counts.open,
      running_intents: counts.running,
      paused_intents: counts.paused,
      done_intents: counts.done,
      blocked_intents: counts.blocked,
      exhausted_intents: counts.exhausted,
      failed_intents: counts.failed,
      stopped_intents: counts.stopped,
      silent_intent_streak: silentStreak,
      silent_intent_ids: silentIntents.map((i) => i.id).slice(0, 20),
      goals_total: counts.goalsTotal,
      open_goals: counts.openGoals,
      met_goals: counts.metGoals,
      abandoned_goals: counts.abandonedGoals,
    },
    last_progress: lastProgress,
    alerts,
    reasons,
    next_steps: nextSteps,
    last_progress_at: iso(lastEvidenceAt),
  };
}
