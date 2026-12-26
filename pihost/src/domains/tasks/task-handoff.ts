/**
 * 任务级长程上下文交接审计（Task-level Handoff Audit）。
 *
 * 背景：`worker_handoffs` 目前是意图级 checkpoint（`save_worker_checkpoint` 仅限当前 worker 的
 * intent），任务长时间运行/多意图并行/预算中断后，新接手的 worker 或 planner 需要跨意图的
 * 任务级交接视图：哪些意图还在活跃、下一步是什么、检查点是新是旧、哪些目标无人推进、
 * 哪些里程碑被声称完成却没有证据、哪些跟进问题被派发未回答。
 *
 * 研究依据（docs/research/2026-12-27.md 第 24 节）：
 * - AgenttackBench（arXiv:2612.30825）：干扰导致停滞、提前声称完成 → 里程碑“声称完成”必须有证据。
 * - I2R-Bench（arXiv:2612.21683）：利用成功幻觉、无效恢复循环 → 活跃意图缺检查点/下一步会重复劳动。
 * - KTH/FOI 人类基准（arXiv:2612.08464）：无进展仍烧预算 → 交接需暴露停滞与陈旧检查点。
 * - FoFBench（arXiv:2612.40708）/ Compare the Effects（2026-12-24）：边界与效果需可复核，交接摘要
 *   只整理已有记录，不构成新的执行授权。
 *
 * 纯函数、确定性、只读：不修改任何意图/检查点/目标状态，不自动重排任务，不替代独立复核。
 */

export interface TaskHandoffCheckpointBody {
  progress?: unknown;
  next_step?: unknown;
  blockers?: unknown;
  evidence_ids?: unknown;
  runtime?: {outcome?: unknown; summary?: unknown};
}

export interface TaskHandoffIntentInput {
  id: number | string;
  title?: unknown;
  state?: unknown;
  attempts?: unknown;
  last_error?: unknown;
  updated_at?: unknown;
  payload?: unknown;
}

export interface TaskHandoffCheckpointInput {
  intent_id: number | string;
  revision?: unknown;
  checkpoint?: unknown;
  updated_at?: unknown;
}

export interface TaskHandoffGoalInput {
  id: number | string;
  title?: unknown;
  state?: unknown;
  priority?: unknown;
  resolution?: unknown;
}

export interface TaskHandoffFollowUpInput {
  id: number | string;
  question?: unknown;
  next_step?: unknown;
  state?: unknown;
  intent_id?: unknown;
}

export interface TaskHandoffMilestoneInput {
  id: string | number;
  title?: unknown;
  status?: unknown;
  intent_id?: number | string;
  evidence_ids?: unknown;
  claimed_complete?: unknown;
}

export interface TaskHandoffInput {
  task: {id: number | string; name?: unknown; status?: unknown; paused?: unknown; updated_at?: unknown};
  intents?: TaskHandoffIntentInput[];
  checkpoints?: TaskHandoffCheckpointInput[];
  open_goals?: TaskHandoffGoalInput[];
  follow_ups?: TaskHandoffFollowUpInput[];
  milestones?: TaskHandoffMilestoneInput[];
  /** 可选：用于校验 checkpoint.evidence_ids 是否真实存在于本任务的证据节点 id 集合 */
  valid_evidence_ids?: Array<number | string>;
  /** 检查点陈旧阈值（小时），默认 24 */
  stale_hours?: number;
}

export type TaskHandoffGapCode =
  | 'intent_active_without_checkpoint'
  | 'intent_active_without_next_step'
  | 'checkpoint_stale'
  | 'blocked_checkpoint'
  | 'checkpoint_evidence_missing'
  | 'intent_active_with_last_error'
  | 'completed_intent_without_outcome'
  | 'open_goal_without_active_intent'
  | 'follow_up_unanswered'
  | 'milestone_claimed_without_evidence'
  | 'milestone_without_owner'
  | 'milestone_owner_not_active';

export interface TaskHandoffGap {
  ref: 'task' | 'intent' | 'milestone' | 'goal' | 'follow_up';
  intent_id?: number;
  milestone_id?: string;
  code: TaskHandoffGapCode;
  severity: 'high' | 'medium' | 'low';
  detail: string;
  recommendation: string;
}

export interface TaskHandoffResumeItem {
  intent_id: number;
  title: string;
  state: string;
  priority: number;
  next_step: string;
  blockers: string;
  last_error: string;
  progress: string;
  has_checkpoint: boolean;
  checkpoint_revision: number | null;
  checkpoint_age_hours: number | null;
}

export interface TaskHandoffReport {
  task: {id: number; name: string; status: string; paused: boolean};
  verdict: 'ready_for_handoff' | 'gaps_found' | 'stalled';
  stalled: boolean;
  summary: {
    intents_total: number;
    active_intents: number;
    completed_intents: number;
    with_checkpoint: number;
    without_checkpoint: number;
    stale_checkpoints: number;
    blocked_intents: number;
    open_goals: number;
    pending_follow_ups: number;
    milestones_total: number;
    milestones_unverified: number;
    gaps_high: number;
    gaps_medium: number;
    gaps_low: number;
  };
  resume_queue: TaskHandoffResumeItem[];
  gaps: TaskHandoffGap[];
  handoff_brief: string[];
  checkpoint_progress: TaskCheckpointProgress;
  recommendations: string[];
  limits: string[];
}

/** 检查点式部分进展分（OSWorld 2.0：二元完成率掩盖部分进展；平均每任务 27.25 个 scoring checkpoints）。 */
export interface TaskCheckpointProgressItem {
  id: string;
  label: string;
  weight: number;
  passed: boolean;
  detail: string;
}

export interface TaskCheckpointProgress {
  /** 0–100 加权部分分（仅用于交接排序，不代表证据充分或可结案）。 */
  score: number;
  /** 仅当全部检查点通过时为真（交接无缺口）。 */
  binary_complete: boolean;
  checkpoints_total: number;
  passed: number;
  failed: string[];
  checkpoints: TaskCheckpointProgressItem[];
  note: string;
}

export const HANDOFF_GAP_OUTPUT_LIMIT = 100;

/** 结案复审附带的任务级交接提醒：只提醒、不阻断，不改变结案判定。 */
export interface CompletionHandoffAdvisory {
  advisory: true;
  blocking: false;
  verdict: TaskHandoffReport['verdict'];
  stalled: boolean;
  counts: {
    gaps_high: number;
    gaps_medium: number;
    gaps_low: number;
    active_intents: number;
    without_checkpoint: number;
    stale_checkpoints: number;
    milestones_unverified: number;
  };
  top_gaps: Array<{
    code: TaskHandoffGapCode;
    severity: 'high' | 'medium' | 'low';
    intent_id?: number;
    milestone_id?: string;
    detail: string;
    recommendation: string;
  }>;
  brief: string[];
  note: string;
}

export const COMPLETION_HANDOFF_TOP_GAPS = 5;

const SEVERITY_ORDER: Record<TaskHandoffGap['severity'], number> = {high: 0, medium: 1, low: 2};

/**
 * 供结案复审（confirm_completion_review）附带的只读提醒摘要。
 * 仅重排/截断 buildTaskHandoffReport 的缺口，不修改任何输入，不参与阻断判定。
 */
export function buildCompletionHandoffAdvisory(input: TaskHandoffInput, now = Date.now()): CompletionHandoffAdvisory {
  const report = buildTaskHandoffReport(input, now);
  const ordered = report.gaps
    .map((gap, index) => ({gap, index}))
    .sort((a, b) => SEVERITY_ORDER[a.gap.severity] - SEVERITY_ORDER[b.gap.severity] || a.index - b.index)
    .slice(0, COMPLETION_HANDOFF_TOP_GAPS)
    .map(({gap}) => ({
      code: gap.code,
      severity: gap.severity,
      ...(gap.intent_id != null ? {intent_id: gap.intent_id} : {}),
      ...(gap.milestone_id != null ? {milestone_id: gap.milestone_id} : {}),
      detail: gap.detail,
      recommendation: gap.recommendation,
    }));
  return {
    advisory: true,
    blocking: false,
    verdict: report.verdict,
    stalled: report.stalled,
    counts: {
      gaps_high: report.summary.gaps_high,
      gaps_medium: report.summary.gaps_medium,
      gaps_low: report.summary.gaps_low,
      active_intents: report.summary.active_intents,
      without_checkpoint: report.summary.without_checkpoint,
      stale_checkpoints: report.summary.stale_checkpoints,
      milestones_unverified: report.summary.milestones_unverified,
    },
    top_gaps: ordered,
    brief: report.handoff_brief.slice(0, 9),
    note: '仅提醒、不阻断结案：交接缺口反映续作信息完整性（检查点/下一步/里程碑证据），不改变目标达成与未完成工作的结案判定；确认结案前请先处理 high/medium 缺口或逐项说明理由。',
  };
}

const DONE_STATES = new Set(['completed', 'complete', 'done', 'closed', 'stopped', 'exhausted', 'cancelled', 'canceled', 'failed', 'fixed']);
const BLOCKED_STATES = new Set(['blocked', 'paused', 'waiting']);
const STALE_TOLERANCE_MS = 5 * 60 * 1000;

function str(v: unknown): string {
  if (typeof v === 'string') return v.normalize('NFKC').trim();
  if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  return '';
}

function toId(v: unknown): number | null {
  const n = typeof v === 'number' ? v : Number(String(v ?? '').trim());
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

function toTime(v: unknown): number | null {
  if (v instanceof Date) return Number.isFinite(v.getTime()) ? v.getTime() : null;
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  const s = str(v);
  if (!s) return null;
  const t = Date.parse(s);
  return Number.isFinite(t) ? t : null;
}

function toIntList(v: unknown): number[] {
  if (!Array.isArray(v)) return [];
  const out: number[] = [];
  for (const item of v) {
    const id = toId(item);
    if (id != null && !out.includes(id)) out.push(id);
  }
  return out;
}

export function buildTaskHandoffReport(input: TaskHandoffInput, now = Date.now()): TaskHandoffReport {
  const staleHoursRaw = Number(input?.stale_hours);
  const staleHours = Number.isFinite(staleHoursRaw) && staleHoursRaw > 0 ? staleHoursRaw : 24;
  const staleMs = staleHours * 3600 * 1000;

  const taskRaw = input?.task ?? {id: 0};
  const taskId = toId(taskRaw.id) ?? 0;
  const taskName = str(taskRaw.name) || `任务 #${taskId}`;
  const taskStatus = str(taskRaw.status) || 'unknown';
  const taskPaused = taskRaw.paused === true || str(taskRaw.paused) === 'true' || str(taskRaw.paused) === 't';
  const taskUpdatedAt = toTime(taskRaw.updated_at);

  const intentsRaw = Array.isArray(input?.intents) ? input.intents : [];
  const intents: Array<{id: number; title: string; state: string; attempts: number; last_error: string; updated_at: number | null}> = [];
  const intentById = new Map<number, {id: number; title: string; state: string; attempts: number; last_error: string; updated_at: number | null}>();
  for (const raw of intentsRaw) {
    const id = toId(raw?.id);
    if (id == null || intentById.has(id)) continue;
    const item = {
      id,
      title: str(raw.title) || `意图 #${id}`,
      state: str(raw.state) || 'open',
      attempts: Number.isFinite(Number(raw.attempts)) ? Math.max(0, Math.trunc(Number(raw.attempts))) : 0,
      last_error: str(raw.last_error),
      updated_at: toTime(raw.updated_at),
    };
    intents.push(item);
    intentById.set(id, item);
  }

  const checkpointsRaw = Array.isArray(input?.checkpoints) ? input.checkpoints : [];
  const checkpointByIntent = new Map<number, {revision: number | null; updated_at: number | null; body: TaskHandoffCheckpointBody}>();
  for (const raw of checkpointsRaw) {
    const intentId = toId(raw?.intent_id);
    if (intentId == null) continue;
    const body = raw.checkpoint && typeof raw.checkpoint === 'object' && !Array.isArray(raw.checkpoint)
      ? (raw.checkpoint as TaskHandoffCheckpointBody)
      : {};
    const revNum = Number(raw.revision);
    checkpointByIntent.set(intentId, {
      revision: Number.isFinite(revNum) ? Math.trunc(revNum) : null,
      updated_at: toTime(raw.updated_at),
      body,
    });
  }

  const validEvidence = Array.isArray(input?.valid_evidence_ids)
    ? new Set(input.valid_evidence_ids.map((v) => toId(v)).filter((v): v is number => v != null))
    : null;

  const gaps: TaskHandoffGap[] = [];
  const addGap = (gap: TaskHandoffGap) => {
    if (gaps.length < HANDOFF_GAP_OUTPUT_LIMIT) gaps.push(gap);
  };

  const resume: TaskHandoffResumeItem[] = [];
  let activeCount = 0;
  let completedCount = 0;
  let withCheckpoint = 0;
  let withoutCheckpoint = 0;
  let staleCheckpoints = 0;
  let blockedIntents = 0;
  let activeWithUsableNextStep = 0;

  const pendingFollowUps = (Array.isArray(input?.follow_ups) ? input.follow_ups : [])
    .filter((f) => ['pending', 'dispatched'].includes(str(f?.state).toLowerCase()));
  const followUpByIntent = new Map<number, number>();
  for (const f of pendingFollowUps) {
    const iid = toId(f.intent_id);
    if (iid != null) followUpByIntent.set(iid, (followUpByIntent.get(iid) ?? 0) + 1);
  }

  for (const intent of intents) {
    const done = DONE_STATES.has(intent.state.toLowerCase());
    const cp = checkpointByIntent.get(intent.id);
    if (done) {
      completedCount++;
      if (!cp) {
        // 已完成意图没有检查点属正常；仅在连 runtime 结论与证据都没有时提示低优先缺口
        addGap({
          ref: 'intent',
          intent_id: intent.id,
          code: 'completed_intent_without_outcome',
          severity: 'low',
          detail: `${intent.title}（${intent.state}）没有交接检查点/运行结论，后续 worker 无法快速确认已完成动作与依据`,
          recommendation: '补记运行结论或 evidence_ids（引用现有证据 ID，不复制正文），避免新 worker 重复已完成动作',
        });
      }
      continue;
    }
    activeCount++;
    const body = cp?.body ?? {};
    const progress = str(body.progress);
    const nextStep = str(body.next_step);
    const blockers = str(body.blockers);
    const runtimeOutcome = str(body.runtime?.outcome);
    const runtimeSummary = str(body.runtime?.summary);
    const evidenceIds = toIntList(body.evidence_ids);
    const blocked = BLOCKED_STATES.has(intent.state.toLowerCase()) || blockers.length > 0;
    if (blocked) blockedIntents++;

    let checkpointStale = false;
    let ageHours: number | null = null;
    if (cp?.updated_at != null) {
      ageHours = Math.max(0, Math.round(((now - cp.updated_at) / 3600000) * 10) / 10);
      const olderThanIntentUpdate = intent.updated_at != null && cp.updated_at + STALE_TOLERANCE_MS < intent.updated_at;
      const olderThanThreshold = now - cp.updated_at > staleMs;
      checkpointStale = olderThanIntentUpdate || olderThanThreshold;
    }

    if (!cp) {
      withoutCheckpoint++;
      addGap({
        ref: 'intent',
        intent_id: intent.id,
        code: 'intent_active_without_checkpoint',
        severity: 'high',
        detail: `活跃意图 ${intent.title}（${intent.state}）没有 worker 检查点：进度/下一步/阻塞项无法跨会话交接`,
        recommendation: '调用 save_worker_checkpoint 记录 progress、next_step、blockers 与 evidence_ids 后再交接或继续长动作',
      });
    } else {
      withCheckpoint++;
      if (!nextStep && !blockers) {
        addGap({
          ref: 'intent',
          intent_id: intent.id,
          code: 'intent_active_without_next_step',
          severity: 'high',
          detail: `活跃意图 ${intent.title}（${intent.state}）的检查点没有 next_step 也没有 blockers：接手者不知道下一步做什么`,
          recommendation: '补写 next_step（具体可执行动作）或 blockers（阻塞原因与解除条件）',
        });
      }
      if (checkpointStale) {
        staleCheckpoints++;
        addGap({
          ref: 'intent',
          intent_id: intent.id,
          code: 'checkpoint_stale',
          severity: 'medium',
          detail: `意图 ${intent.title} 的检查点（rev=${cp.revision ?? '?'}，约 ${ageHours ?? '?'} 小时前）早于意图最近更新或超过 ${staleHours} 小时阈值：可能已过时`,
          recommendation: '续作前先核对当前状态并保存新检查点，不要直接按旧 next_step 重放动作',
        });
      }
      if (blockers) {
        addGap({
          ref: 'intent',
          intent_id: intent.id,
          code: 'blocked_checkpoint',
          severity: 'medium',
          detail: `意图 ${intent.title} 存在阻塞项：${blockers.slice(0, 160)}`,
          recommendation: '在交接摘要置顶阻塞项，写明解除条件与所需授权/信息；不要静默重试同一路径',
        });
      }
      if (validEvidence && evidenceIds.some((eid) => !validEvidence.has(eid))) {
        const missing = evidenceIds.filter((eid) => !validEvidence.has(eid));
        addGap({
          ref: 'intent',
          intent_id: intent.id,
          code: 'checkpoint_evidence_missing',
          severity: 'medium',
          detail: `意图 ${intent.title} 的检查点引用了不存在的证据 ID：${missing.join(', ')}`,
          recommendation: '核对 evidence_ids 是否属于本任务且未被删除；修正检查点引用',
        });
      }
    }
    if (intent.last_error) {
      addGap({
        ref: 'intent',
        intent_id: intent.id,
        code: 'intent_active_with_last_error',
        severity: 'medium',
        detail: `活跃意图 ${intent.title}（${intent.state}，attempts=${intent.attempts}）记录了 last_error：${intent.last_error.slice(0, 160)}`,
        recommendation: '先处理 last_error（或改为 blocked 并写明原因），避免新 worker 直接重复失败路径',
      });
    }
    if (nextStep || blockers) activeWithUsableNextStep++;

    let priority = 40;
    if (intent.state.toLowerCase() === 'blocked') priority += 15;
    if (!cp) priority += 25;
    else if (checkpointStale) priority += 15;
    if (blockers) priority += 10;
    if (intent.last_error) priority += 10;
    if (intent.attempts >= 2) priority += 5;
    priority += Math.min(9, (followUpByIntent.get(intent.id) ?? 0) * 3);
    if (runtimeOutcome && !progress) priority += 5;
    resume.push({
      intent_id: intent.id,
      title: intent.title,
      state: intent.state,
      priority,
      next_step: nextStep || runtimeSummary || intent.last_error || '',
      blockers,
      last_error: intent.last_error,
      progress,
      has_checkpoint: !!cp,
      checkpoint_revision: cp?.revision ?? null,
      checkpoint_age_hours: ageHours,
    });
  }
  resume.sort((a, b) => b.priority - a.priority || a.intent_id - b.intent_id);

  // 未完成目标
  const openGoals = (Array.isArray(input?.open_goals) ? input.open_goals : [])
    .filter((g) => {
      const st = str(g?.state).toLowerCase();
      if (['met', 'achieved', 'resolved', 'done', 'closed', 'cancelled', 'canceled', 'abandoned'].includes(st)) return false;
      const res = g?.resolution;
      if (res && typeof res === 'object' ? Object.keys(res as object).length > 0 : str(res).length > 0) return false;
      return true;
    });
  if (openGoals.length && activeCount === 0) {
    addGap({
      ref: 'task',
      code: 'open_goal_without_active_intent',
      severity: 'medium',
      detail: `任务仍有 ${openGoals.length} 个未完成目标，但没有任何活跃意图在推进`,
      recommendation: '为未完成目标创建/恢复意图，或在交接摘要中明确标记为不继续并说明原因',
    });
  }

  if (pendingFollowUps.length) {
    addGap({
      ref: 'task',
      code: 'follow_up_unanswered',
      severity: 'low',
      detail: `有 ${pendingFollowUps.length} 个跟进问题处于 pending/dispatched 尚未回答`,
      recommendation: '交接时列出待回答问题与对应意图；派发不等于解决，需用实际证据回答或说明无需继续',
    });
  }

  // 里程碑断言缺口
  const milestones = Array.isArray(input?.milestones) ? input.milestones : [];
  let milestonesUnverified = 0;
  for (const m of milestones) {
    const mid = str(m?.id) || '?';
    const title = str(m?.title) || `里程碑 ${mid}`;
    const status = str(m?.status).toLowerCase();
    const claimed = m?.claimed_complete === true || str(m?.claimed_complete) === 'true' || ['done', 'completed', 'complete', 'achieved', 'passed', 'resolved'].includes(status);
    const evidenceIds = toIntList(m?.evidence_ids);
    const ownerId = toId(m?.intent_id);
    if (claimed) {
      if (!evidenceIds.length) {
        milestonesUnverified++;
        addGap({
          ref: 'milestone',
          milestone_id: mid,
          code: 'milestone_claimed_without_evidence',
          severity: 'high',
          detail: `里程碑「${title}」被声称完成（status=${status || 'claimed_complete'}）但没有绑定任何 evidence_ids`,
          recommendation: '为声称完成的里程碑绑定实际证据 ID（观察输出/对照/复核），否则不能计入任务完成度',
        });
      }
      continue;
    }
    if (ownerId == null || !intentById.has(ownerId)) {
      addGap({
        ref: 'milestone',
        milestone_id: mid,
        code: 'milestone_without_owner',
        severity: 'medium',
        detail: `里程碑「${title}」未完成且没有关联到任务内意图（intent_id=${ownerId ?? '空'}）`,
        recommendation: '为里程碑指定负责意图，或在交接摘要中说明不需要继续',
      });
    } else {
      const owner = intentById.get(ownerId)!;
      if (DONE_STATES.has(owner.state.toLowerCase())) {
        addGap({
          ref: 'milestone',
          milestone_id: mid,
          code: 'milestone_owner_not_active',
          severity: 'medium',
          detail: `里程碑「${title}」未完成，但其负责意图 #${ownerId} 已是 ${owner.state} 状态`,
          recommendation: '重新打开/新建负责意图，或确认里程碑是否应标记完成并补证据',
        });
      }
    }
  }

  const high = gaps.filter((g) => g.severity === 'high').length;
  const medium = gaps.filter((g) => g.severity === 'medium').length;
  const low = gaps.filter((g) => g.severity === 'low').length;
  const taskTerminal = DONE_STATES.has(taskStatus.toLowerCase());
  const stalled = !taskTerminal && activeCount > 0 && activeWithUsableNextStep === 0;
  const verdict: TaskHandoffReport['verdict'] = stalled ? 'stalled' : gaps.length ? 'gaps_found' : 'ready_for_handoff';

  const gapCodes = new Set(gaps.map((g) => g.code));
  const cpItems: TaskCheckpointProgressItem[] = [
    {id: 'active_intents_checkpointed', label: '活跃意图均有交接检查点', weight: 20, passed: withoutCheckpoint === 0, detail: `无检查点的活跃意图 ${withoutCheckpoint} 个`},
    {id: 'active_intents_next_step', label: '活跃意图检查点都有下一步或阻塞项', weight: 20, passed: !gapCodes.has('intent_active_without_next_step'), detail: gapCodes.has('intent_active_without_next_step') ? '存在既无 next_step 也无 blockers 的活跃意图' : '所有活跃意图都有可执行下一步或明确阻塞项'},
    {id: 'no_stale_checkpoints', label: '无陈旧检查点', weight: 10, passed: staleCheckpoints === 0, detail: `陈旧检查点 ${staleCheckpoints} 个（阈值 ${staleHours} 小时）`},
    {id: 'checkpoint_evidence_valid', label: '检查点引用的证据均存在', weight: 10, passed: !gapCodes.has('checkpoint_evidence_missing'), detail: gapCodes.has('checkpoint_evidence_missing') ? '存在引用不存在证据 ID 的检查点' : '未发现引用失效证据'},
    {id: 'goals_resolved', label: '无未完成目标', weight: 15, passed: openGoals.length === 0, detail: `未完成目标 ${openGoals.length} 个`},
    {id: 'follow_ups_answered', label: '无未回答跟进问题', weight: 10, passed: pendingFollowUps.length === 0, detail: `待回答跟进问题 ${pendingFollowUps.length} 个`},
    {id: 'milestones_evidence_backed', label: '声称完成里程碑均有证据且负责意图有效', weight: 15, passed: !gapCodes.has('milestone_claimed_without_evidence') && !gapCodes.has('milestone_owner_not_active'), detail: `被声称完成但无证据的里程碑 ${milestonesUnverified} 个`},
  ];
  const cpPassed = cpItems.filter((c) => c.passed).length;
  const checkpointProgress: TaskCheckpointProgress = {
    score: cpItems.reduce((sum, c) => sum + (c.passed ? c.weight : 0), 0),
    binary_complete: cpPassed === cpItems.length,
    checkpoints_total: cpItems.length,
    passed: cpPassed,
    failed: cpItems.filter((c) => !c.passed).map((c) => c.id),
    checkpoints: cpItems,
    note: 'OSWorld 2.0：二元完成率会掩盖部分进展（最强配置 binary 20.6% vs partial 54.8%）；checkpoint_progress.score 仅用于交接排序与进展沟通，binary_complete 才代表交接无缺口，部分进展不能替代证据与验收。',
  };

  const brief: string[] = [];
  brief.push(`任务 #${taskId} ${taskName}（状态=${taskStatus}${taskPaused ? '，已暂停' : ''}）：活跃意图 ${activeCount} / 总 ${intents.length}，检查点覆盖 ${withCheckpoint} / 活跃 ${activeCount}，阻塞 ${blockedIntents}，未回答跟进 ${pendingFollowUps.length}，未完成目标 ${openGoals.length}。`);
  if (resume.length) {
    brief.push('续作队列（按优先级）：');
    for (const r of resume.slice(0, 5)) {
      const parts = [`意图 #${r.intent_id} [${r.state}] ${r.title}`];
      if (r.next_step) parts.push(`下一步：${r.next_step.slice(0, 140)}`);
      else parts.push('下一步：缺失');
      if (r.blockers) parts.push(`阻塞：${r.blockers.slice(0, 80)}`);
      parts.push(r.has_checkpoint ? `检查点 rev=${r.checkpoint_revision ?? '?'}（${r.checkpoint_age_hours ?? '?'}h 前）` : '无检查点');
      brief.push('- ' + parts.join('；'));
    }
  } else if (!taskTerminal) {
    brief.push('没有活跃意图：若任务仍需推进，请为未完成目标创建/恢复意图。');
  }
  if (openGoals.length) brief.push(`未完成目标：${openGoals.slice(0, 4).map((g) => `#${str(g.id)} ${str(g.title) || '（无标题）'}`).join('；')}`);
  if (gaps.length) {
    brief.push('优先缺口：');
    const ordered = [...gaps].sort((a, b) => ({high: 0, medium: 1, low: 2}[a.severity] - {high: 0, medium: 1, low: 2}[b.severity]));
    for (const g of ordered.slice(0, 4)) brief.push(`- [${g.severity}] ${g.detail}`);
  }
  brief.push('说明：本交接摘要只整理已有记录与缺失项，不构成新的执行授权；续作仍须遵守任务原始授权、范围与约束，并使用实际证据验收。');

  const recommendations: string[] = [];
  if (stalled) recommendations.push('检测到停滞风险：存在活跃意图但没有任何可用的下一步（next_step），先要求当前 worker 保存检查点或由规划者重新分解目标。');
  if (high) recommendations.push(`有 ${high} 个高优先交接缺口（活跃意图缺检查点/下一步、里程碑无证据声称完成）：交接前先补齐，避免新 worker 空转或重复副作用。`);
  if (medium) recommendations.push(`有 ${medium} 个中优先缺口（陈旧检查点/阻塞项/引用失效/last_error/目标或里程碑无人推进）：在交接摘要中逐项写明处理建议。`);
  if (low) recommendations.push(`有 ${low} 个低优先提醒（已完成意图无结论、跟进问题待回答）：用于交接沟通，不阻塞继续执行。`);
  if (!recommendations.length) recommendations.push('交接状态良好：活跃意图均有可用检查点与下一步，里程碑无未经验证的完成声明；仍建议在长动作前保存新检查点。');
  recommendations.push('本审计为只读纯函数：不修改意图/检查点/目标/里程碑状态，不自动重排任务，不替代独立复核与人工确认。');

  const limits = [
    `检查点陈旧阈值默认 ${staleHours} 小时且与意图最近更新时间比较（容差 5 分钟）；不同任务节奏可调整 stale_hours。`,
    '仅分析调用方提供的意图、检查点、目标、跟进问题与里程碑记录；不读取对话正文、不验证证据真实性（见 audit_evidence_authenticity）。',
    '优先级分数为确定性启发式（活跃 40 + 缺检查点/陈旧/阻塞/last_error/attempts/跟进问题加权），用于排序续作顺序，不代表漏洞或任务严重程度。',
    '不修改任何状态、不自动创建/重开意图、不替代人工判断；交接摘要不是新的执行授权。',
  ];

  return {
    task: {id: taskId, name: taskName, status: taskStatus, paused: taskPaused},
    verdict,
    stalled,
    summary: {
      intents_total: intents.length,
      active_intents: activeCount,
      completed_intents: completedCount,
      with_checkpoint: withCheckpoint,
      without_checkpoint: withoutCheckpoint,
      stale_checkpoints: staleCheckpoints,
      blocked_intents: blockedIntents,
      open_goals: openGoals.length,
      pending_follow_ups: pendingFollowUps.length,
      milestones_total: milestones.length,
      milestones_unverified: milestonesUnverified,
      gaps_high: high,
      gaps_medium: medium,
      gaps_low: low,
    },
    resume_queue: resume,
    gaps,
    handoff_brief: brief,
    checkpoint_progress: checkpointProgress,
    recommendations: [...new Set(recommendations)],
    limits,
  };
}
