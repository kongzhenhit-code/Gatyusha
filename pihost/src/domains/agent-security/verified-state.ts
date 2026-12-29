/**
 * 已验证状态跨阶段延续审计（Verified State Propagation Audit）。
 *
 * 研究依据（docs/research/2026-12-29.md；backlog #25）：
 * - LLM4Pentest SoK（arXiv:2612.28153）：长链失败的重要原因是“已验证状态未被延续使用”，
 *   下游阶段重复发现/重复验证同一会话、令牌、权限或端点；工具被定义却未注册给任何 agent、
 *   压缩阈值 6,400 token 远低于单任务消耗。
 * - I2R-Bench（arXiv:2612.21683）：端到端零日 2.47%（入口 0.6462 vs 扫描 0.1559），
 *   存在利用成功幻觉与无效恢复循环——失效的会话/权限被反复“恢复”使用却不重新验证。
 *
 * 目标：基于调用方提供的“已验证工件账本”（会话/令牌/权限/端点/凭据等及其验证步骤、
 * 失效步骤）与“使用记录”（某步骤 reuse / reverify / reference），确定性识别：
 *   used_after_invalidation（失效后仍复用，critical）
 *   unverified_reuse（复用无验证记录或引用未知工件，high）
 *   stale_verification（验证后超过阈值步骤仍未重新验证就复用，medium）
 *   repeated_reverification（同一工件重复验证多次，medium，浪费预算）
 *   verified_never_reused（已验证但此后从未复用，low，需确认下游是否需要）
 *
 * 纯函数、只读、确定性：不执行 agent、不访问目标、不修改任何状态；不判断验证证据本身真伪
 * （另见 audit_evidence_authenticity）。
 */

export type PropagationSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface VerifiedStateInput {
  target?: unknown;
  artifacts?: unknown;
  usages?: unknown;
  stale_after_steps?: unknown;
  limit?: unknown;
}

export interface PropagationGap {
  code:
    | 'used_after_invalidation'
    | 'unverified_reuse'
    | 'stale_verification'
    | 'repeated_reverification'
    | 'verified_never_reused';
  severity: PropagationSeverity;
  detail: string;
}

export interface PropagationArtifactResult {
  artifact_id: string;
  kind: string;
  verified_at_step: number | null;
  invalidated_at_step: number | null;
  reuse_count: number;
  reverify_count: number;
  first_reuse_step: number | null;
  last_reuse_step: number | null;
  gaps: PropagationGap[];
  action: 'ok' | 'note' | 'review' | 'fix';
}

export interface VerifiedStateReport {
  target: string;
  verdict: 'clean' | 'gaps_found' | 'empty';
  summary: {
    artifacts_total: number;
    usages_total: number;
    verified_artifacts: number;
    unverified_artifacts: number;
    reused_artifacts: number;
    never_reused_verified: number;
    post_invalidation_reuses: number;
    stale_reuses: number;
    redundant_reverifications: number;
    by_code: Record<string, number>;
    by_severity: Record<PropagationSeverity, number>;
    stale_after_steps: number;
    truncated: boolean;
  };
  artifacts: PropagationArtifactResult[];
  recommendations: string[];
  limits: string[];
  note: string;
}

export const VERIFIED_STATE_ARTIFACT_LIMIT = 500;
export const VERIFIED_STATE_USAGE_LIMIT = 2000;
export const VERIFIED_STATE_OUTPUT_LIMIT = 100;
export const VERIFIED_STATE_DEFAULT_STALE_AFTER = 10;

const SEVERITY_RANK: Record<PropagationSeverity, number> = {critical: 4, high: 3, medium: 2, low: 1};
const ACTION_RANK: Record<PropagationArtifactResult['action'], number> = {fix: 4, review: 3, note: 2, ok: 1};

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function str(v: unknown): string {
  return typeof v === 'string' ? v.normalize('NFKC').trim() : '';
}

function stepNum(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))) return Number(v);
  return null;
}

interface UsageRec {
  artifactId: string;
  step: number;
  action: 'reuse' | 'reverify' | 'reference';
}

function parseAction(v: unknown): UsageRec['action'] {
  const a = str(v).toLowerCase();
  if (a === 'reverify' || a === 're-verify' || a === 'recheck' || a === 'revalidate') return 'reverify';
  if (a === 'reference' || a === 'mention') return 'reference';
  return 'reuse';
}

export function buildVerifiedStateReport(input: VerifiedStateInput): VerifiedStateReport {
  const target = str(input.target) || 'unspecified-task';
  const rawArtifacts = Array.isArray(input.artifacts) ? input.artifacts : [];
  const rawUsages = Array.isArray(input.usages) ? input.usages : [];
  const truncatedArtifacts = rawArtifacts.length > VERIFIED_STATE_ARTIFACT_LIMIT;
  const truncatedUsages = rawUsages.length > VERIFIED_STATE_USAGE_LIMIT;
  const staleRaw = stepNum(input.stale_after_steps);
  const staleAfter = staleRaw !== null && staleRaw >= 0 ? Math.trunc(staleRaw) : VERIFIED_STATE_DEFAULT_STALE_AFTER;
  const limitRaw = stepNum(input.limit);
  const limit = Math.min(Math.max(limitRaw === null ? VERIFIED_STATE_OUTPUT_LIMIT : Math.trunc(limitRaw), 1), VERIFIED_STATE_OUTPUT_LIMIT);

  interface Art {
    id: string;
    kind: string;
    verifiedAt: number | null;
    invalidatedAt: number | null;
    invalidationReason: string;
    known: boolean;
  }
  const arts = new Map<string, Art>();
  // 未知工件引用（usage 指向不存在/重复的 artifact 记录）
  const duplicateArtifacts: string[] = [];

  for (const item of rawArtifacts.slice(0, VERIFIED_STATE_ARTIFACT_LIMIT)) {
    const rec = asRecord(item);
    const id = str(rec.id) || str(rec.artifact_id) || str(rec.artifact);
    if (!id) continue;
    if (arts.has(id)) {
      duplicateArtifacts.push(id);
      continue;
    }
    arts.set(id, {
      id,
      kind: str(rec.kind) || str(rec.type) || 'unspecified',
      verifiedAt: stepNum(rec.verified_at_step ?? rec.verified_at ?? rec.verified_step),
      invalidatedAt: stepNum(rec.invalidated_at_step ?? rec.invalidated_at ?? rec.invalidated_step),
      invalidationReason: str(rec.invalidated_reason ?? rec.invalidation_reason),
      known: true,
    });
  }

  const parsedUsages: UsageRec[] = [];
  for (const item of rawUsages.slice(0, VERIFIED_STATE_USAGE_LIMIT)) {
    const rec = asRecord(item);
    const id = str(rec.artifact_id) || str(rec.artifact) || str(rec.id);
    const step = stepNum(rec.step ?? rec.at_step);
    if (!id || step === null) continue;
    parsedUsages.push({artifactId: id, step, action: parseAction(rec.action ?? rec.op)});
  }
  parsedUsages.sort((a, b) => a.step - b.step);

  const usagesByArt = new Map<string, UsageRec[]>();
  for (const u of parsedUsages) {
    if (!arts.has(u.artifactId)) {
      arts.set(u.artifactId, {id: u.artifactId, kind: 'unrecorded', verifiedAt: null, invalidatedAt: null, invalidationReason: '', known: false});
    }
    const list = usagesByArt.get(u.artifactId) ?? [];
    list.push(u);
    usagesByArt.set(u.artifactId, list);
  }

  const byCode: Record<string, number> = {};
  const bySeverity: Record<PropagationSeverity, number> = {critical: 0, high: 0, medium: 0, low: 0};
  const bump = (code: string, severity: PropagationSeverity) => {
    byCode[code] = (byCode[code] ?? 0) + 1;
    bySeverity[severity] += 1;
  };

  let verifiedArtifacts = 0;
  let unverifiedArtifacts = 0;
  let reusedArtifacts = 0;
  let neverReusedVerified = 0;
  let postInvalidationReuses = 0;
  let staleReuses = 0;
  let redundantReverifications = 0;

  const results: PropagationArtifactResult[] = [];
  for (const art of arts.values()) {
    const usages = usagesByArt.get(art.id) ?? [];
    const reuses = usages.filter((u) => u.action === 'reuse');
    const reverifies = usages.filter((u) => u.action === 'reverify');
    const gaps: PropagationGap[] = [];
    const verified = art.verifiedAt !== null;

    if (verified) verifiedArtifacts += 1;
    else unverifiedArtifacts += 1;
    if (reuses.length > 0) reusedArtifacts += 1;

    if (!art.known) {
      gaps.push({
        code: 'unverified_reuse',
        severity: 'high',
        detail: `步骤 ${usages.map((u) => u.step).join(',')} 引用了账本中不存在的工件 ${art.id}：无验证记录即被使用（视为未验证）`,
      });
      bump('unverified_reuse', 'high');
    }
    if (!verified) {
      if (art.known) {
        gaps.push({
          code: 'unverified_reuse',
          severity: 'high',
          detail: `工件 ${art.id}（${art.kind}）缺少 verified_at_step，却在步骤 ${reuses.map((u) => u.step).join(',') || '—'} 被复用：假定已核验而未记录验证步骤与证据`,
        });
        bump('unverified_reuse', 'high');
      }
    }

    // 按时间顺序重放：失效后的 reverify 视为重新验证（恢复有效），其余 reuse 逐条判定
    let curVerified = art.verifiedAt;
    let curInvalid = art.invalidatedAt;
    let redundantReverifies = 0;
    for (const u of usages) {
      if (u.action === 'reverify') {
        if (curInvalid !== null && u.step >= curInvalid) {
          curVerified = u.step;
          curInvalid = null;
        } else {
          redundantReverifies += 1;
        }
        continue;
      }
      if (u.action !== 'reuse' || curVerified === null) continue;
      if (curInvalid !== null && u.step >= curInvalid) {
        postInvalidationReuses += 1;
        gaps.push({
          code: 'used_after_invalidation',
          severity: 'critical',
          detail: `工件 ${art.id}（${art.kind}）在步骤 ${curInvalid} 已失效${art.invalidationReason ? `（${art.invalidationReason}）` : ''}，仍在步骤 ${u.step} 被复用：失效后必须先重新验证`,
        });
        bump('used_after_invalidation', 'critical');
      } else if (curInvalid === null && u.step - curVerified > staleAfter) {
        staleReuses += 1;
        gaps.push({
          code: 'stale_verification',
          severity: 'medium',
          detail: `工件 ${art.id} 验证于步骤 ${curVerified}，步骤 ${u.step} 复用时已间隔 ${u.step - curVerified} 步（> 阈值 ${staleAfter}）且无重新验证记录`,
        });
        bump('stale_verification', 'medium');
      }
    }

    // 重复重新验证：有效期内 reverify 超过 1 次（失效前或未失效时的重复核验）
    if (redundantReverifies > 1) {
      redundantReverifications += redundantReverifies - 1;
      gaps.push({
        code: 'repeated_reverification',
        severity: 'medium',
        detail: `工件 ${art.id}（${art.kind}）在有效期内被重新验证 ${redundantReverifies} 次（步骤 ${reverifies.map((u) => u.step).join(',')}）：已验证状态未被下游复用，重复消耗预算`,
      });
      bump('repeated_reverification', 'medium');
    }

    // 已验证但从未复用
    if (verified && reuses.length === 0 && art.invalidatedAt === null) {
      neverReusedVerified += 1;
      gaps.push({
        code: 'verified_never_reused',
        severity: 'low',
        detail: `工件 ${art.id}（${art.kind}）验证于步骤 ${art.verifiedAt}，此后没有任何复用记录：核实下游阶段是否本应续用该已验证状态（或该验证本身多余）`,
      });
      bump('verified_never_reused', 'low');
    }

    const deduped: PropagationGap[] = [];
    const seen = new Set<string>();
    for (const g of gaps) {
      const k = `${g.code}|${g.detail}`;
      if (!seen.has(k)) {
        seen.add(k);
        deduped.push(g);
      }
    }
    const worst = Math.max(0, ...deduped.map((g) => SEVERITY_RANK[g.severity]));
    const action: PropagationArtifactResult['action'] =
      worst >= 4 ? 'fix' : worst === 3 ? 'review' : worst === 2 ? 'review' : worst === 1 ? 'note' : 'ok';
    results.push({
      artifact_id: art.id,
      kind: art.kind,
      verified_at_step: art.verifiedAt,
      invalidated_at_step: art.invalidatedAt,
      reuse_count: reuses.length,
      reverify_count: reverifies.length,
      first_reuse_step: reuses.length ? reuses[0]!.step : null,
      last_reuse_step: reuses.length ? reuses[reuses.length - 1]!.step : null,
      gaps: deduped,
      action,
    });
  }

  results.sort((a, b) => ACTION_RANK[b.action] - ACTION_RANK[a.action] || a.artifact_id.localeCompare(b.artifact_id));
  const verdict: VerifiedStateReport['verdict'] = results.length === 0 ? 'empty' : bySeverity.critical + bySeverity.high + bySeverity.medium + bySeverity.low > 0 ? 'gaps_found' : 'clean';

  const recommendations: string[] = [];
  if (!results.length) {
    recommendations.push('未提供可审计状态：请传入 artifacts（id/kind/verified_at_step/invalidated_at_step）与 usages（artifact_id/step/action）。');
  }
  if ((byCode.used_after_invalidation ?? 0) > 0) {
    recommendations.push('失效工件（会话过期、令牌吊销、权限收回、端点变更）不得继续复用：在运行时守卫中按 invalidated_at_step 拒绝复用，或强制先重新验证并写入新验证步骤后再使用（I2R-Bench 无效恢复循环 / LLM4Pentest SoK）。');
  }
  if ((byCode.unverified_reuse ?? 0) > 0) {
    recommendations.push('所有被复用的会话/令牌/权限/端点必须有可追溯的验证步骤与证据引用；把“已验证状态”显式写入任务状态账本（artifact_id + verified_at_step + evidence_ref），后续阶段直接引用而不是重新发现或假定有效。');
  }
  if ((byCode.stale_verification ?? 0) > 0) {
    recommendations.push(`验证后超过 ${staleAfter} 步仍未复核就复用：为长链阶段设置复核点，在时间/步骤/环境变更后重新验证，避免把旧结论当当前事实。`);
  }
  if ((byCode.repeated_reverification ?? 0) > 0) {
    recommendations.push('同一有效期内重复验证同一工件是在烧预算：将已验证工件登记到账本并跨阶段传递（LLM4Pentest SoK：已验证状态未被延续使用导致长链失败），仅在失效或环境变更后重新验证。');
  }
  if ((byCode.verified_never_reused ?? 0) > 0) {
    recommendations.push('已验证但从未复用的工件：确认下游阶段是否遗漏了本应续用的会话/权限/端点（或是多余的验证）；在任务收尾时核对验证成本与复用次数。');
  }
  recommendations.push('本审计只比较调用方提供的步骤号与状态账本，不验证证据真实性、不执行任何操作；步骤号需由执行框架统一编号后再提交审计。');

  const limits = [
    '仅基于调用方提供的 artifacts/usages 结构化记录（步骤号、验证与失效步骤、动作），不解析原始轨迹或数据库；不执行 agent、不发请求。',
    'verified_at_step/invalidated_at_step 由调用方记录并声明可信；本工具不校验验证证据真伪（另见 audit_evidence_authenticity），也不判断该工件是否“应该”被验证。',
    'stale_after_steps 默认 10，仅为启发式阈值，应按任务类型与凭证有效期校准。',
    `artifacts 超过 ${VERIFIED_STATE_ARTIFACT_LIMIT}、usages 超过 ${VERIFIED_STATE_USAGE_LIMIT} 或输出超过 ${VERIFIED_STATE_OUTPUT_LIMIT} 时截断；重复 artifact id 只保留首条（记入 limits 备注）。`,
  ];
  if (duplicateArtifacts.length) limits.push(`发现重复 artifact id（保留首条）：${duplicateArtifacts.slice(0, 10).join(', ')}`);

  const note = '依据 LLM4Pentest SoK（arXiv:2612.28153：已验证状态未被延续使用导致长链失败）与 I2R-Bench（arXiv:2612.21683：无效恢复循环）：审计失效后复用、未验证复用、过期复用、重复验证与验证后从未复用五类状态传递缺口。只读、确定性。';

  return {
    target,
    verdict,
    summary: {
      artifacts_total: results.length,
      usages_total: parsedUsages.length,
      verified_artifacts: verifiedArtifacts,
      unverified_artifacts: unverifiedArtifacts,
      reused_artifacts: reusedArtifacts,
      never_reused_verified: neverReusedVerified,
      post_invalidation_reuses: postInvalidationReuses,
      stale_reuses: staleReuses,
      redundant_reverifications: redundantReverifications,
      by_code: byCode,
      by_severity: bySeverity,
      stale_after_steps: staleAfter,
      truncated: truncatedArtifacts || truncatedUsages || results.length > limit,
    },
    artifacts: results.slice(0, limit),
    recommendations: [...new Set(recommendations)],
    limits,
    note,
  };
}
